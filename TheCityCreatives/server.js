'use strict';

const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {AsyncLocalStorage}=require('node:async_hooks');
const {Pool}=require('pg');
const app = express();
const dir = path.resolve(process.env.DATA_DIR || path.join(__dirname,'data'));
const publicDir = path.join(__dirname,'public');
const secret = process.env.TCC_SECRET || crypto.randomBytes(32).toString('hex');
const ownerUser = (process.env.TCC_USER || 'MAFIA').trim() || 'MAFIA';
const production = !!process.env.RENDER || process.env.NODE_ENV==='production';
const ownerPassword = process.env.TCC_PASSWORD || (production ? null : '01');
const allPermissions = ['applications.read','applications.review','applications.delete','config.write','logs.read','logs.clear','whitelist.read','whitelist.review','whitelist.delete','whitelist.config','sanctions.read','sanctions.write'];
const owner = { id:'owner', username:ownerUser, role:'owner', permissions:allPermissions, enabled:ownerPassword!==null, version:1 };
const norm = s => String(s).trim().toLowerCase();
const equal = (a,b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(),crypto.createHash('sha256').update(String(b)).digest());
const sign = s => crypto.createHmac('sha256',secret).update(s).digest('base64url');

// Storage: local JSON for development, or PostgreSQL for persistent Render deployments.
// One private row per existing document; write transactions lock rows in a stable order.
const defaults={config:{staffOpen:true,whitelistOpen:true},postulaciones:[],whitelist:[],sanctions:[],logs:[],accounts:[],discordProfiles:[]};
const storageContext=new AsyncLocalStorage();
const databaseUrl=(process.env.DATABASE_URL||'').trim();
let pool=null;
function localSave(name,value) {
  const target=path.join(dir,name+'.json'),tmp=target+'.'+crypto.randomUUID()+'.tmp';
  try {
    fs.writeFileSync(tmp,JSON.stringify(value,null,2),{mode:0o600,flag:'wx',flush:true});
    fs.renameSync(tmp,target);
  }finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp)}
}
function localRead(name){return JSON.parse(fs.readFileSync(path.join(dir,name+'.json'),'utf8'))}
function validStore(name,value){
  return name==='config' ? !!value&&typeof value==='object'&&!Array.isArray(value) : Array.isArray(value);
}
function seed(name,value){
  const file=path.join(dir,name+'.json');
  const data=fs.existsSync(file)?localRead(name):value;
  if(!validStore(name,data))throw new Error('Invalid seed data: '+name);
  return data;
}
function save(name,value){
  if(!Object.hasOwn(defaults,name)||!validStore(name,value))throw new Error('Invalid storage value');
  if(!pool)return localSave(name,value);
  const ctx=storageContext.getStore();
  if(!ctx||ctx.readOnly)throw new Error('Database write outside transaction');
  ctx.data[name]=structuredClone(value);ctx.dirty.add(name);
}
function read(name){
  if(!Object.hasOwn(defaults,name))throw new Error('Invalid storage name');
  if(!pool)return localRead(name);
  const ctx=storageContext.getStore();
  if(!ctx||!Object.hasOwn(ctx.data,name))throw new Error('Database read outside transaction');
  return structuredClone(ctx.data[name]);
}
function safeDbError(err){
  // Avoid logging the DSN, password, SQL data, or arbitrary error payloads.
  const code=String(err?.code||'DB_ERROR');
  console.error('Error de base de datos:',/^[A-Z0-9_]+$/.test(code)?code:'DB_ERROR');
}
async function initStorage(){
  if(!databaseUrl){
    if(production)throw new Error('DATABASE_URL requerida en producción');
    fs.mkdirSync(dir,{recursive:true,mode:0o700});
    for(const [name,value] of Object.entries(defaults))if(!fs.existsSync(path.join(dir,name+'.json')))localSave(name,value);
    console.log('Almacenamiento JSON local (DATABASE_URL no configurada).');
    if(production)console.warn('Los datos locales pueden perderse en redespliegues de Render.');
    return;
  }
  const url=new URL(databaseUrl);
  if(!['postgres:','postgresql:'].includes(url.protocol))throw new Error('DATABASE_URL must be PostgreSQL');
  // Never allow URL ssl options to override certificate verification.
  for(const key of ['sslmode','sslcert','sslkey','sslrootcert','ssl'])url.searchParams.delete(key);
  const loopback=['localhost','127.0.0.1','[::1]'].includes(url.hostname);
  const ssl=loopback&&process.env.DATABASE_SSL==='false'?false:{rejectUnauthorized:true,...(process.env.DATABASE_CA?{ca:process.env.DATABASE_CA.replace(/\\n/g,'\n')}:{})};
  pool=new Pool({connectionString:url.toString(),ssl,max:3,connectionTimeoutMillis:10000,idleTimeoutMillis:20000,query_timeout:20000});
  pool.on('error',safeDbError);
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(483762199)");
    await client.query('CREATE SCHEMA IF NOT EXISTS tcc_private');
    await client.query('REVOKE ALL ON SCHEMA tcc_private FROM PUBLIC');
    await client.query('CREATE TABLE IF NOT EXISTS tcc_private.documents (name text PRIMARY KEY, value jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())');
    await client.query('REVOKE ALL ON TABLE tcc_private.documents FROM PUBLIC');
    await client.query('ALTER TABLE tcc_private.documents ENABLE ROW LEVEL SECURITY');
    for(const role of ['anon','authenticated','service_role']){
      const exists=await client.query('SELECT 1 FROM pg_roles WHERE rolname=$1',[role]);
      if(exists.rowCount){
        await client.query('REVOKE ALL ON SCHEMA tcc_private FROM '+role);
        await client.query('REVOKE ALL ON TABLE tcc_private.documents FROM '+role);
      }
    }
    for(const [name,value] of Object.entries(defaults)){
      const exists=await client.query('SELECT 1 FROM tcc_private.documents WHERE name=$1',[name]);
      if(!exists.rowCount)await client.query('INSERT INTO tcc_private.documents(name,value) VALUES($1,$2::jsonb) ON CONFLICT (name) DO NOTHING',[name,JSON.stringify(seed(name,value))]);
    }
    await client.query('COMMIT');
    console.log('Almacenamiento PostgreSQL conectado; datos existentes conservados.');
  }catch(err){await client.query('ROLLBACK').catch(()=>{});throw err}
  finally{client.release()}
}
async function storageMiddleware(req,res,next){
  if(!pool)return next();
  const readOnly=req.method==='GET'||req.method==='HEAD';
  const configOnly=readOnly&&req.originalUrl.split('?')[0].toLowerCase()==='/api/config';
  let client;
  try{
    client=await pool.connect();
    await client.query(readOnly?'BEGIN READ ONLY':'BEGIN');
    const {rows}=await client.query(configOnly?"SELECT name,value FROM tcc_private.documents WHERE name='config'":'SELECT name,value FROM tcc_private.documents ORDER BY name'+(readOnly?'':' FOR UPDATE'));
    const data=Object.create(null);
    for(const row of rows)if(Object.hasOwn(defaults,row.name)&&validStore(row.name,row.value))data[row.name]=row.value;
    for(const name of configOnly?['config']:Object.keys(defaults))if(!Object.hasOwn(data,name))throw new Error('Missing or invalid storage document');
    const ctx={data,dirty:new Set(),readOnly};
    const originalJson=res.json.bind(res);
    let ending=false;
    const finish=async(body,closed=false)=>{
      if(ending)return;ending=true;
      let broken=false;
      try{
        if(closed||res.statusCode>=500){await client.query('ROLLBACK')}
        else{
          for(const name of ctx.dirty)await client.query('UPDATE tcc_private.documents SET value=$2::jsonb,updated_at=now() WHERE name=$1',[name,JSON.stringify(ctx.data[name])]);
          await client.query('COMMIT');
        }
        if(!closed&&!res.destroyed)originalJson(body);
      }catch(err){
        broken=true;safeDbError(err);
        await client.query('ROLLBACK').catch(()=>{});
        if(!res.headersSent&&!res.destroyed)originalJson.call(res.status(503),{error:'Base de datos no disponible. No se confirmó la operación.'});
      }finally{client.release(broken)}
    };
    res.json=body=>{void finish(body);return res};
    res.once('close',()=>{if(!ending)void finish(undefined,true)});
    return storageContext.run(ctx,next);
  }catch(err){
    safeDbError(err);
    if(client){await client.query('ROLLBACK').catch(()=>{});client.release(true)}
    return res.status(503).json({error:'Base de datos no disponible. Intenta de nuevo más tarde.'});
  }
}
function log(action,actor='Sistema',target=null,detail=null) {
  const logs=read('logs');
  logs.unshift({id:crypto.randomUUID(),action,actor,target,detail,date:new Date().toISOString()});
  save('logs',logs.slice(0,3000));
}
// Durable application delivery jobs: the verdict and queued steps commit together.
// The worker uses the official bot REST API, independently of the Wispbyte gateway.
const discordBotToken=(process.env.DISCORD_BOT_TOKEN||'').trim();
const wlGuild='992737495290744903';
const wlTicket='https://discord.com/channels/992737495290744903/1300661550755086336';
const wlRoles=['1335688589173981246','1300655740293484595'];
const isDiscordId=v=>typeof v==='string'&&/^\d{17,22}$/.test(v);
const wlReviewChannel='1587368248608038923';
const staffReviewChannel='1499555105266208909';
const wlSite='https://thecitycreatives.lunafy.dev';
const wlReviewQuestions=[
 ['experienciaRP','¿Podrías decirme tu experiencia en Roleplay, por favor?'],
 ['edad','¿Qué edad tienes?'],
 ['nombrePersonaje','¿Cuál es el nombre completo de tu personaje?'],
 ['edadPersonaje','¿Qué edad tiene tu personaje?'],
 ['nacionalidad','¿Cuál es la nacionalidad de tu personaje?'],
 ['historia','¿Cuéntanos la historia de tu personaje?'],
 ['casoDM','Estás caminando por la calle y un jugador se acerca y comienza a golpearte sin ningún motivo ni rol previo. ¿Qué regla está incumpliendo y qué harías?'],
 ['casoEvasion','Estás siendo perseguido por la policía y decides desconectarte del servidor para evitar que te arresten. ¿Qué regla incumples?'],
 ['meDo','Escribe un ejemplo de rol utilizando los comandos /me y /do.'],
 ['casoDiscusion','Dos personas comienzan una discusión y una de ellas te insulta. ¿Puedes sacar un arma y dispararle inmediatamente? Explica tu respuesta.']
];
// Email is kept in the protected staff panel, not replicated to Discord.
const staffReviewQuestions=[
 ['edad','¿Qué edad tienes?'],
 ['horas','¿Cuántas horas al día puedes dedicarle al servidor?'],
 ['motivacion','¿Por qué quieres formar parte del equipo de Staff?'],
 ['experienciaMTA','¿Has sido Staff en otro servidor de MTA:SA? Explica tu experiencia.'],
 ['experiencia','¿Tienes experiencia como Staff?'],
 ['reportes','¿Cómo manejarías varios reportes al mismo tiempo?'],
 ['normas','¿Qué harías si no conoces la respuesta a un reporte o desconoces una regla?'],
 ['seleccion','¿Por qué deberíamos seleccionarte a ti y no a otro postulante?'],
 ['tiempoServidor','¿Cuánto tiempo llevas jugando en nuestro servidor?'],
 ['aceptacion','Explícame por qué tendría que aceptarte a ti en vez de otra persona que se postula para Staff.'],
 ['dispuesto','¿Estás dispuesto a ser Soporte y estar activo?']
];
function clipDiscord(value,max){
  const text=String(value??'').trim()||'Sin respuesta';
  if(text.length<=max)return text;
  let part=text.slice(0,max-1);
  if(/[\uD800-\uDBFF]$/.test(part))part=part.slice(0,-1);
  return part+'…';
}
function trustedAvatar(value){
  return typeof value==='string'&&/^https:\/\/cdn\.discordapp\.com\/(?:avatars\/\d{17,22}\/(?:a_)?[a-f0-9]{32}\.(?:png|gif)\?size=256|embed\/avatars\/[0-5]\.png)$/.test(value)?value:null;
}
async function verifyWlChannel(channelId){
  // Refuse to post questionnaire answers if the target is not in the official guild,
  // or @everyone can see it. Staff still must maintain appropriate role permissions.
  const c=await discordBotRequest('GET','/channels/'+channelId);
  if(!c.ok)return {...c,unknown:false};
  const ch=c.data;
  if(ch?.id!==channelId||ch.guild_id!==wlGuild||![0,5].includes(ch.type)||!Array.isArray(ch.permission_overwrites))
    return {ok:false,error:'El canal de registros no es un canal de texto válido del servidor oficial.'};
  const roles=await discordBotRequest('GET','/guilds/'+wlGuild+'/roles');
  if(!roles.ok)return {...roles,unknown:false};
  try{
    const everyone=roles.data.find(x=>x.id===wlGuild);
    if(!everyone||!/^[0-9]+$/.test(everyone.permissions))throw Error();
    let bits=BigInt(everyone.permissions);
    if(bits&8n)return {ok:false,error:'No se puede verificar la privacidad del canal: @everyone tiene permiso Administrador.'};
    const overwrite=ch.permission_overwrites.find(x=>x.id===wlGuild&&x.type===0);
    if(overwrite)bits=(bits&~BigInt(overwrite.deny))|BigInt(overwrite.allow);
    if(bits&1024n)return {ok:false,error:'El canal es visible para @everyone. Hazlo privado antes de publicar las respuestas.'};
    return {ok:true};
  }catch{return {ok:false,error:'No se pudo verificar que el canal sea privado.'}}
}
function wlChannelPayload(job){
  const r=job.record||{},steps=r.notification?.steps||[],staff=job.file==='postulaciones';
  const status=s=>!s?'— Sin registro':s.state==='done'?'✅ Confirmado':s?.state==='failed'?'❌ Fallido':s?.state==='unknown'?'⚠ Sin confirmar':'⏳ Pendiente';
  const maxAnswer=staff?300:360;
  const answers=(staff?staffReviewQuestions:wlReviewQuestions).map(([key,q],i)=>({name:(i+1)+'. '+q,value:clipDiscord(r[key],maxAnswer),raw:String(r[key]??'').trim()||'Sin respuesta'}));
  const long=answers.some(a=>a.raw.length>maxAnswer)||(r.reviewMessage||'').length>200;
  const reviewDate=typeof r.reviewedAt==='string'&&Number.isFinite(Date.parse(r.reviewedAt))?new Date(r.reviewedAt).toISOString():new Date().toISOString();
  const dm=steps.find(x=>x.kind==='dm');
  const roleLines=staff?[]:wlRoles.map((id,i)=>'Rol '+(i+1)+': '+status(steps.find(x=>x.kind==='role'&&x.id===id)));
  const embed={
    color:staff?0x9a63ff:0x60d99a,
    author:{name:'THE CITY CREATIVES • '+(staff?'STAFF':'WHITELIST'),icon_url:wlSite+'/logo-navidad.png'},
    title:staff?'🎉 Postulación Staff aceptada · Nuevo candidato':'✅ Whitelist aprobada · Nuevo ciudadano',
    description:'**Postulante:** <@'+job.discordId+'> — '+clipDiscord(r.discordUsername||r.discord||r.nombrePersonaje,100)+'\n**Revisado por:** '+clipDiscord(r.reviewedBy,100)+(isDiscordId(r.reviewedByDiscordId)?' (<@'+r.reviewedByDiscordId+'>)':'')+'\n**Estado:** Aceptada'+(r.reviewMessage?'\n**Mensaje del Staff:** '+clipDiscord(r.reviewMessage,200):'')+(long?'\n📎 Las respuestas íntegras están en el archivo adjunto.':'')+(staff?'\n🔒 Correo electrónico reservado al panel.':''),
    fields:[...answers.map(({name,value})=>({name,value,inline:false})),{name:'📬 Estado de entrega al publicar',value:'Mensaje privado: '+status(dm)+(roleLines.length?'\n'+roleLines.join('\n'):''),inline:false}],
    image:{url:wlSite+'/banner-navidad.gif?v=5.5'},
    footer:{text:'TheCityCreatives • Registro privado de Staff • '+clipDiscord(r.id,60),icon_url:wlSite+'/logo-navidad.png'},
    timestamp:reviewDate
  };
  const avatar=trustedAvatar(r.discordAvatar);
  if(avatar)embed.thumbnail={url:avatar};
  const payload={embeds:[embed],allowed_mentions:{parse:[]},nonce:job.notificationId.replace(/-/g,'').slice(0,21)+'ch',enforce_nonce:true};
  if(!long)return payload;
  const filename=staff?'staff-respuestas.txt':'whitelist-respuestas.txt';
  const full=['TheCityCreatives — '+(staff?'Postulación Staff aceptada':'Whitelist aceptada'),'ID solicitud: '+r.id,'Discord ID: '+job.discordId,'Revisado por: '+(r.reviewedBy||'—'),'Fecha: '+reviewDate,'','Mensaje del Staff: '+(r.reviewMessage||'—'),'',...answers.flatMap(a=>[a.name,a.raw,''])].join('\n');
  const form=new FormData();
  payload.attachments=[{id:0,filename,description:staff?'Respuestas de Staff (correo reservado al panel)':'Formulario de Whitelist completo'}];
  form.append('payload_json',JSON.stringify(payload));
  form.append('files[0]',new Blob([full],{type:'text/plain;charset=utf-8'}),filename);
  return form;
}
async function executeWlChannel(job){
  if(!['whitelist','postulaciones'].includes(job.file)||job.verdict!=='aceptada')return {ok:false,error:'Solo se publican solicitudes aceptadas.'};
  const channelId=job.file==='postulaciones'?staffReviewChannel:wlReviewChannel;
  const privacy=await verifyWlChannel(channelId);
  if(!privacy.ok)return privacy;
  const result=await discordBotRequest('POST','/channels/'+channelId+'/messages',wlChannelPayload(job));
  if(result.ok&&!isDiscordId(result.data?.id))return {ok:false,unknown:true,error:'Discord no devolvió un ID válido del registro.'};
  return result;
}

function wlNotification(item,status,file){
  if(!isDiscordId(item.discordId))return {state:'unlinked',reason:'Esta solicitud no tiene una cuenta Discord verificada.'};
  const steps=[];
  if(file==='whitelist'&&status==='aceptada')for(const id of wlRoles)steps.push({kind:'role',id,state:'queued'});
  steps.push({kind:'dm',state:'queued'});
  if(status==='aceptada')steps.push({kind:'channel',state:'queued'});
  return {id:crypto.randomUUID(),state:'queued',steps,createdAt:new Date().toISOString()};
}
function updateNotificationState(n){
  n.state=n.steps.some(s=>s.state==='processing')?'processing':n.steps.some(s=>s.state==='queued')?'queued':n.steps.every(s=>s.state==='done')?'done':'attention';
}
async function wlWorkerTransaction(fn){
  if(!pool){
    const data={whitelist:localRead('whitelist'),postulaciones:localRead('postulaciones')},logs=localRead('logs');
    const result=fn(data,logs);
    if(result.changed){for(const name of ['postulaciones','whitelist'])localSave(name,data[name]);localSave('logs',logs.slice(0,3000))}
    return result.value;
  }
  const c=await pool.connect();
  try{
    await c.query('BEGIN');
    const {rows}=await c.query("SELECT name,value FROM tcc_private.documents WHERE name IN ('logs','postulaciones','whitelist') ORDER BY name FOR UPDATE");
    const values=Object.fromEntries(rows.map(r=>[r.name,r.value]));
    if(!Array.isArray(values.whitelist)||!Array.isArray(values.postulaciones)||!Array.isArray(values.logs))throw Error('Missing notification data');
    const result=fn(values,values.logs);
    if(result.changed){
      for(const name of ['logs','postulaciones','whitelist'])await c.query('UPDATE tcc_private.documents SET value=$2::jsonb,updated_at=now() WHERE name=$1',[name,JSON.stringify(name==='logs'?values.logs.slice(0,3000):values[name])]);
    }
    await c.query('COMMIT');return result.value;
  }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e}finally{c.release()}
}
function workerLog(logs,item,step,result,file){
  logs.unshift({id:crypto.randomUUID(),action:(file==='whitelist'?'Whitelist':'Staff')+' Discord: '+(step.kind==='dm'?'mensaje privado':step.kind==='channel'?'registro privado':'rol '+step.id)+' · '+result,actor:'Bot TCC',target:item.id,detail:[step.error,step.messageId?'ID mensaje: '+step.messageId:null,item.reviewedBy?'Revisado por: '+item.reviewedBy:null].filter(Boolean).join(' · ')||null,date:new Date().toISOString()});
}
function claimWlStep(data,logs){
  let changed=false;
  const now=Date.now();
  const entries=['postulaciones','whitelist'].flatMap(file=>data[file].map(item=>({file,item}))).sort((a,b)=>String(a.item.notification?.createdAt||'').localeCompare(String(b.item.notification?.createdAt||'')));
  for(const {file,item} of entries){
    const n=item.notification;
    if(!n?.steps||!isDiscordId(item.discordId)||!['aceptada','rechazada'].includes(item.status))continue;
    for(const step of n.steps){
      if(step.state==='processing'&&step.leaseUntil<=now){
        delete step.claim;delete step.leaseUntil;
        if(['dm','channel'].includes(step.kind)){
          step.state='unknown';step.error='El envío quedó sin confirmar tras un reinicio. Reintenta solo si es necesario.';
          workerLog(logs,item,step,'sin confirmar',file);
        }else{step.state='queued';delete step.error}
        changed=true;
      }
    }
    updateNotificationState(n);
    if(n.steps.some(x=>x.state==='processing'))continue;
    const step=n.steps.find(x=>x.state==='queued');
    if(!step)continue;
    step.state='processing';step.claim=crypto.randomUUID();step.leaseUntil=now+180000;delete step.error;updateNotificationState(n);
    return {changed:true,value:{file,itemId:item.id,notificationId:n.id,discordId:item.discordId,verdict:item.status,reviewMessage:item.reviewMessage||'',claim:step.claim,kind:step.kind,roleId:step.id,...(step.kind==='channel'?{record:structuredClone(item)}:{})}};
  }
  return {changed,value:null};
}
async function discordBotRequest(method,pathname,body){
  for(let attempt=0;attempt<2;attempt++){
    let r;
    try{const multipart=body instanceof FormData;r=await fetch('https://discord.com/api/v10'+pathname,{method,headers:{Authorization:'Bot '+discordBotToken,...(body&&!multipart?{'Content-Type':'application/json'}:{})},...(body?{body:multipart?body:JSON.stringify(body)}:{}),signal:AbortSignal.timeout(12000)})}
    catch{return {ok:false,unknown:true,error:'Discord no respondió a tiempo.'}}
    if(r.ok){
      if(r.status===204)return {ok:true};
      return {ok:true,data:await r.json().catch(()=>({}))};
    }
    const data=await r.json().catch(()=>({}));
    if(r.status===429&&attempt===0){
      const wait=Number(data.retry_after);
      if(Number.isFinite(wait)&&wait>=0&&wait<=10){await new Promise(resolve=>setTimeout(resolve,Math.ceil(wait*1000)+250));continue}
    }
    const errors={401:'Token del bot inválido.',403:data.code===50007?'El usuario no acepta mensajes privados.':'El bot no tiene permisos suficientes o el usuario bloqueó los mensajes.',404:'El usuario o rol no está disponible en el servidor oficial.',429:'Discord limitó temporalmente la operación.'};
    return {ok:false,unknown:r.status>=500,error:errors[r.status]||'Discord devolvió un error HTTP '+r.status+'.'};
  }
  return {ok:false,error:'Discord limitó temporalmente la operación.'};
}
async function executeWlStep(job){
  if(job.kind==='channel')return executeWlChannel(job);
  if(job.kind==='role'){
    if(job.file!=='whitelist'||job.verdict!=='aceptada'||!wlRoles.includes(job.roleId))return {ok:false,error:'Rol no autorizado.'};
    return discordBotRequest('PUT','/guilds/'+wlGuild+'/members/'+job.discordId+'/roles/'+job.roleId);
  }
  if(job.kind!=='dm')return {ok:false,error:'Acción desconocida.'};
  const channel=await discordBotRequest('POST','/users/@me/channels',{recipient_id:job.discordId});
  if(!channel.ok)return {...channel,unknown:false}; // No message was attempted yet.
  if(!isDiscordId(channel.data?.id))return {ok:false,error:'Discord no devolvió un canal privado válido.'};
  const accepted=job.verdict==='aceptada';
  const staff=job.file==='postulaciones';
  const title=staff?(accepted?'🎉 **¡Felicidades! Has pasado la postulación de Staff de TheCityCreatives.**':'❌ **Tu postulación de Staff de TheCityCreatives fue rechazada.**'):(accepted?'✅ **¡Tu Whitelist de TheCityCreatives fue aceptada!**':'❌ **Tu Whitelist de TheCityCreatives fue rechazada.**');
  const content=title+(accepted?'\n\nAbre un ticket en nuestro Discord oficial para continuar'+(staff?' con el proceso de ingreso al equipo de Staff':'')+': '+wlTicket:'')+
    (job.reviewMessage?'\n\n**Mensaje del Staff:**\n'+job.reviewMessage:'')+
    '\n\nPuedes consultar el estado en https://thecitycreatives.lunafy.dev/thecity/perfil';
  const result=await discordBotRequest('POST','/channels/'+channel.data.id+'/messages',{content,allowed_mentions:{parse:[]},nonce:job.notificationId.replace(/-/g,'').slice(0,24),enforce_nonce:true});
  if(result.ok&&!isDiscordId(result.data?.id))return {ok:false,unknown:true,error:'Discord no devolvió un ID de mensaje válido.'};
  return result;
}
async function finishWlStep(job,result){
  return wlWorkerTransaction((data,logs)=>{
    const item=data[job.file].find(x=>x.id===job.itemId),n=item?.notification;
    const step=n?.id===job.notificationId?n.steps.find(x=>x.claim===job.claim):null;
    if(!step||step.state!=='processing')return {changed:false};
    step.state=result.ok?'done':result.unknown&&['dm','channel'].includes(step.kind)?'unknown':'failed';
    if(!result.ok)step.error=result.error||'Error de Discord';
    else if(['dm','channel'].includes(step.kind)&&isDiscordId(result.data?.id))step.messageId=result.data.id;
    step.finishedAt=new Date().toISOString();delete step.claim;delete step.leaseUntil;
    updateNotificationState(n);workerLog(logs,item,step,step.state==='done'?'completado':step.state==='unknown'?'sin confirmar':'fallido',job.file);
    return {changed:true};
  });
}
let wlWorkerBusy=false;
async function runWlWorker(){
  if(!discordBotToken||wlWorkerBusy)return;
  wlWorkerBusy=true;
  try{
    for(let i=0;i<12;i++){
      const job=await wlWorkerTransaction(claimWlStep);
      if(!job)break;
      let result;
      try{result=await executeWlStep(job)}catch{result={ok:false,unknown:true,error:'No se confirmó la respuesta de Discord.'}}
      await finishWlStep(job,result);
    }
  }catch(err){console.error('No se pudo procesar una notificación de postulaciones.');safeDbError(err)}
  finally{wlWorkerBusy=false}
}
function startWlWorker(){
  if(!discordBotToken){console.warn('Configura DISCORD_BOT_TOKEN para enviar notificaciones de postulaciones.');return}
  setInterval(()=>void runWlWorker(),7000).unref();void runWlWorker();
}

function account(id) { return id==='owner' ? owner : read('accounts').find(a=>a.id===id); }
function profile(a) { return {id:a.id,username:a.username,role:a.role,permissions:a.permissions,enabled:a.enabled,createdAt:a.createdAt}; }
function passwordHash(password,salt=crypto.randomBytes(16).toString('hex')) {
  return {salt,hash:crypto.scryptSync(password,salt,64).toString('hex')};
}
function verifyPassword(password,a) {
  if (a.id==='owner') return equal(password,ownerPassword);
  return equal(passwordHash(password,a.salt).hash,a.hash);
}
function validUsername(s) { return typeof s==='string' && /^[A-Za-z0-9_.-]{3,32}$/.test(s); }
function validPassword(s) { return typeof s==='string' && s.length>=8 && s.length<=128; }
function validPermissions(p) { return Array.isArray(p) && p.every(x=>allPermissions.includes(x)); }
function permissions(p) {
  const set=new Set(p);
  if(set.has('applications.review')||set.has('applications.delete'))set.add('applications.read');
  if(set.has('logs.clear'))set.add('logs.read');
  if(set.has('whitelist.review')||set.has('whitelist.delete'))set.add('whitelist.read');
  if(set.has('sanctions.write'))set.add('sanctions.read');
  return [...set];
}

app.disable('x-powered-by');
if(process.env.RENDER) app.set('trust proxy',1);
app.use((req,res,next)=>{
  res.set({
    'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
    'Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://cdn.discordapp.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
  });
  let p; try {p=decodeURIComponent(req.path)} catch {return res.sendStatus(400)}
  if(/(?:^|\/)\.|(?:^|\/)data(?:\/|$)|\.(?:json|js|env)(?:\/|$)/i.test(p)) return res.sendStatus(403);
  if(p.startsWith('/api/') || p==='/thecity/tcc' || p==='/thecity/perfil') res.set('Cache-Control','no-store');
  next();
});
app.use(express.json({limit:'96kb'}));
app.use('/api',(req,res,next)=>{
  if(['/auth/discord','/auth/discord/callback','/auth/discord/logout'].includes(req.path.toLowerCase().replace(/\/$/,'')))return next();
  return storageMiddleware(req,res,next);
});
const limits=new Map();
function limit(key,max,ms) {return(req,res,next)=>{
  const now=Date.now();
  for(const [k,v] of limits) if(v.end<=now) limits.delete(k);
  const k=key+':'+req.ip;
  let v=limits.get(k)||{count:0,end:now+ms};
  v.count++;limits.set(k,v);
  if(v.count>max){res.set('Retry-After',String(Math.ceil((v.end-now)/1000)));return res.status(429).json({error:'Demasiados intentos. Intenta más tarde.'})}
  next();
};}
// Public Discord identities are independent of staff accounts and permissions.
const discordClientId=(process.env.DISCORD_CLIENT_ID||'').trim();
const discordClientSecret=(process.env.DISCORD_CLIENT_SECRET||'').trim();
const discordRedirectUri=(process.env.DISCORD_REDIRECT_URI||'').trim();
const discordEnabled=Boolean(/^\d{17,22}$/.test(discordClientId)&&discordClientSecret&&/^https:\/\/[^\s]+\/api\/auth\/discord\/callback$/.test(discordRedirectUri));
const discordSign=(purpose,value)=>crypto.createHmac('sha256',discordClientSecret).update('tcc-discord-v1:'+purpose+':'+value).digest('base64url');
function discordSeal(purpose,data){
  const payload=Buffer.from(JSON.stringify(data)).toString('base64url');
  return payload+'.'+discordSign(purpose,payload);
}
function discordOpen(purpose,token){
  try{
    if(!discordEnabled||typeof token!=='string'||token.length>2048)return null;
    const [p,s,...extra]=token.split('.');
    if(!p||!s||extra.length||!equal(discordSign(purpose,p),s))return null;
    const v=JSON.parse(Buffer.from(p,'base64url').toString());
    return Number.isSafeInteger(v.exp)&&v.exp>Date.now()?v:null;
  }catch{return null}
}
function cookieValue(req,key){
  const part=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(key+'='));
  try{return part?decodeURIComponent(part.slice(key.length+1)):''}catch{return ''}
}
const discordCookie={httpOnly:true,secure:production||discordRedirectUri.startsWith('https:'),sameSite:'lax',path:'/'};
const stateCookie='tcc_discord_state',sessionCookie='tcc_discord_session';
function discordSession(req){
  const s=discordOpen('session',cookieValue(req,sessionCookie));
  return s&&typeof s.id==='string'&&/^\d{17,22}$/.test(s.id)?s:null;
}
const portalRoutes={'/':'index','/thecity':'index','/thecity/postular':'postular','/thecity/whitelist':'whitelist','/thecity/normativa':'normativa','/thecity/equipo':'equipo','/thecity/tcc':'tcc','/thecity/perfil':'perfil'};
function safeDestination(value){
  return typeof value==='string'&&Object.hasOwn(portalRoutes,value)?value:'/thecity';
}
function gateUrl(next,error){
  const q=new URLSearchParams({next:safeDestination(next)});
  if(error)q.set('error',error);
  return '/thecity/acceso?'+q;
}
function verifiedDiscord(req){
  const session=discordSession(req);
  return session?read('discordProfiles').find(x=>x.id===session.id)||null:null;
}
function requireDiscord(req,res,next){
  const user=verifiedDiscord(req);
  if(!user)return res.status(401).json({error:'Debes iniciar sesión con Discord para continuar.',code:'DISCORD_REQUIRED'});
  req.discordUser=user;next();
}
async function persistDiscord(user){
  function apply(rows){
    const prev=rows.find(x=>x.id===user.id),now=new Date().toISOString();
    const profile={...user,createdAt:prev?.createdAt||now,lastLoginAt:now};
    return [...rows.filter(x=>x.id!==user.id),profile];
  }
  if(!pool){localSave('discordProfiles',apply(localRead('discordProfiles')));return}
  const c=await pool.connect();
  try{
    await c.query('BEGIN');
    const {rows}=await c.query("SELECT value FROM tcc_private.documents WHERE name='discordProfiles' FOR UPDATE");
    if(!rows.length||!Array.isArray(rows[0].value))throw Error('Missing Discord profiles');
    await c.query("UPDATE tcc_private.documents SET value=$1::jsonb,updated_at=now() WHERE name='discordProfiles'",[JSON.stringify(apply(rows[0].value))]);
    await c.query('COMMIT');
  }catch(e){await c.query('ROLLBACK').catch(()=>{});throw e}finally{c.release()}
}
app.get('/api/auth/discord',limit('discord-login',15,600000),(req,res)=>{
  const next=safeDestination(req.query.next);
  if(!discordEnabled)return res.redirect(gateUrl(next,'config'));
  const state=crypto.randomBytes(32).toString('base64url');
  res.cookie(stateCookie,discordSeal('state',{state,next,exp:Date.now()+600000}),{...discordCookie,maxAge:600000});
  const params=new URLSearchParams({client_id:discordClientId,response_type:'code',redirect_uri:discordRedirectUri,scope:'identify',state});
  res.redirect('https://discord.com/oauth2/authorize?'+params);
});
app.get('/api/auth/discord/callback',limit('discord-callback',20,600000),async(req,res)=>{
  const state=discordOpen('state',cookieValue(req,stateCookie));
  res.clearCookie(stateCookie,discordCookie);
  if(!discordEnabled)return res.redirect(gateUrl(state?.next,'config'));
  if(!state||typeof req.query.state!=='string'||!equal(state.state,req.query.state))return res.redirect(gateUrl(null,'state'));
  if(typeof req.query.code!=='string'||!req.query.code||req.query.code.length>2048)return res.redirect(gateUrl(state.next,'cancel'));
  try{
    const tokenResponse=await fetch('https://discord.com/api/v10/oauth2/token',{
      method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
      body:new URLSearchParams({client_id:discordClientId,client_secret:discordClientSecret,grant_type:'authorization_code',code:req.query.code,redirect_uri:discordRedirectUri}),signal:AbortSignal.timeout(10000)
    });
    if(!tokenResponse.ok)throw Error('OAuth token rejected');
    const tokens=await tokenResponse.json();
    if(typeof tokens.access_token!=='string')throw Error('Missing OAuth token');
    const uResponse=await fetch('https://discord.com/api/v10/users/@me',{headers:{Authorization:'Bearer '+tokens.access_token},signal:AbortSignal.timeout(10000)});
    if(!uResponse.ok)throw Error('OAuth identity rejected');
    const u=await uResponse.json();
    if(typeof u.id!=='string'||!/^\d{17,22}$/.test(u.id)||typeof u.username!=='string'||!u.username||u.username.length>100)throw Error('Invalid identity');
    const avatar=typeof u.avatar==='string'&&/^(?:a_)?[a-f0-9]{32}$/.test(u.avatar)?u.avatar:null;
    const fallback=u.discriminator&&u.discriminator!=='0'&&/^\d{4}$/.test(u.discriminator)?Number(u.discriminator)%5:Number((BigInt(u.id)>>22n)%6n);
    const avatarUrl=avatar?'https://cdn.discordapp.com/avatars/'+u.id+'/'+avatar+(avatar.startsWith('a_')?'.gif':'.png')+'?size=256':'https://cdn.discordapp.com/embed/avatars/'+fallback+'.png';
    await persistDiscord({id:u.id,username:u.username,displayName:typeof u.global_name==='string'&&u.global_name.trim()?u.global_name.slice(0,100):u.username,avatarUrl});
    res.cookie(sessionCookie,discordSeal('session',{id:u.id,exp:Date.now()+7*86400000}),{...discordCookie,maxAge:7*86400000});
    res.redirect(safeDestination(state.next));
  }catch(e){
    console.error('No se completó la autenticación de Discord.');
    res.redirect(gateUrl(state.next,'login'));
  }
});
app.post('/api/auth/discord/logout',(req,res)=>{
  if(req.get('Sec-Fetch-Site')==='cross-site')return res.status(403).json({error:'Origen no permitido'});
  res.clearCookie(sessionCookie,discordCookie);res.json({ok:true});
});
app.get('/api/discord/me',limit('discord-profile',90,60000),(req,res)=>{
  const session=discordSession(req);
  if(!session)return res.json({authenticated:false,enabled:discordEnabled});
  const user=read('discordProfiles').find(x=>x.id===session.id);
  if(!user)return res.json({authenticated:false,enabled:discordEnabled});
  const history=[];
  for(const [name,type] of [['postulaciones','Staff'],['whitelist','Whitelist']]){
    for(const x of read(name))if(x.discordId===user.id)history.push({id:x.id,type,status:x.status,date:x.date,message:x.reviewMessage||'',reviewedAt:x.reviewedAt||null,ticketUrl:x.status==='aceptada'?wlTicket:null});
  }
  history.sort((a,b)=>String(b.date).localeCompare(String(a.date)));
  res.json({authenticated:true,enabled:true,user,history});
});

const revoked=new Map();
function auth(req,res,next){
  let v,a;
  const discord=verifiedDiscord(req);
  if(!discord)return res.status(401).json({error:'Debes iniciar sesión con Discord para continuar.',code:'DISCORD_REQUIRED'});
  try {
    const header=req.get('Authorization')||'';
    if(!header.startsWith('Bearer ')) throw Error();
    const [p,s,...rest]=header.slice(7).split('.');
    if(!p||!s||rest.length||!equal(sign(p),s)) throw Error();
    v=JSON.parse(Buffer.from(p,'base64url'));
    if(!v.exp||v.exp<=Date.now()||!v.jti||revoked.has(v.jti)||v.discordId!==discord.id) throw Error();
    a=account(v.sub);
    if(!a||!a.enabled||a.version!==v.ver) throw Error();
    // Owner token invalidation also follows changes to the environment credentials.
    if(a.id==='owner' && v.credential!==sign(ownerUser+'\0'+ownerPassword)) throw Error();
  } catch {return res.status(401).json({error:'Sesión inválida o expirada'});}
  req.actor=a;req.session=v;next();
}
function permit(p){return(req,res,next)=>{
  if(req.actor.role==='owner'||req.actor.permissions.includes(p)) return next();
  res.status(403).json({error:'No tienes permiso para realizar esta acción.'});
};}
function ownerOnly(req,res,next){
  if(req.actor.role!=='owner') return res.status(403).json({error:'Solo el propietario puede gestionar cuentas.'});
  next();
}

app.post(['/api/auth/login','/api/tcc/login'],limit('login',8,900000),requireDiscord,(req,res)=>{
  const {username,password}=req.body||{};
  if(typeof username!=='string'||typeof password!=='string'||username.length>100||password.length>128)
    return res.status(400).json({error:'Credenciales inválidas'});
  const a=norm(username)===norm(ownerUser)?owner:read('accounts').find(x=>norm(x.username)===norm(username));
  if(a?.id==='owner'&&!a.enabled){
    log('Inicio de sesión fallido','Usuario no autenticado',null,'Cuenta propietaria sin configurar');
    return res.status(503).json({error:'Cuenta propietaria sin configurar. Define TCC_PASSWORD en las variables de entorno del alojamiento y vuelve a iniciar.'});
  }
  if(!a||!a.enabled||!verifyPassword(password,a)){
    log('Inicio de sesión fallido','Usuario no autenticado',null,username.replace(/[\r\n\t]/g,' ').slice(0,100));
    return res.status(401).json({error:'Credenciales incorrectas o cuenta deshabilitada. Si eres propietario, verifica TCC_USER y TCC_PASSWORD en Render.'});
  }
  const payload={sub:a.id,ver:a.version,discordId:req.discordUser.id,exp:Date.now()+3600000,jti:crypto.randomUUID()};
  if(a.id==='owner')payload.credential=sign(ownerUser+'\0'+ownerPassword);
  const p=Buffer.from(JSON.stringify(payload)).toString('base64url');
  log('Inicio de sesión',a.username);
  res.json({token:p+'.'+sign(p),user:profile(a)});
});
app.get('/api/tcc/me',auth,(req,res)=>res.json(profile(req.actor)));
app.post('/api/tcc/logout',auth,(req,res)=>{
  for(const [key,exp] of revoked)if(exp<=Date.now())revoked.delete(key);
  revoked.set(req.session.jti,req.session.exp);
  log('Cierre de sesión',req.actor.username);
  res.json({ok:true});
});


function config() {
  const c=read('config');
  return {staffOpen:c.staffOpen!==false,whitelistOpen:c.whitelistOpen!==false};
}
app.get('/api/config',(req,res)=>res.json(config()));
app.put('/api/config',auth,(req,res)=>{
  const updates=req.body||{}, keys=Object.keys(updates);
  if(!keys.length||keys.some(k=>!['staffOpen','whitelistOpen'].includes(k)||typeof updates[k]!=='boolean'))return res.status(400).json({error:'Estado inválido'});
  const allowed=k=>req.actor.role==='owner'||req.actor.permissions.includes(k==='staffOpen'?'config.write':'whitelist.config');
  if(keys.some(k=>!allowed(k)))return res.status(403).json({error:'No tienes permiso para cambiar esa convocatoria.'});
  const c=config();for(const k of keys)c[k]=updates[k];save('config',c);
  for(const k of keys)log((k==='staffOpen'?'Convocatoria Staff':'Convocatoria Whitelist')+(c[k]?' abierta':' cerrada'),req.actor.username);
  res.json(c);
});
const staffFields=['email','discord','edad','horas','motivacion','experienciaMTA','experiencia','reportes','normas','seleccion','tiempoServidor','aceptacion','dispuesto'];
const whitelistFields=['experienciaRP','edad','nombrePersonaje','edadPersonaje','nacionalidad','historia','casoDM','casoEvasion','meDo','casoDiscusion'];
function formRoutes({routes,postPath,file,fields,permission,openKey,label}) {
  app.post(postPath,requireDiscord,limit('apply-'+file,3,3600000),(req,res)=>{
    if(!config()[openKey])return res.status(409).json({error:'Convocatoria cerrada'});
    const b=req.body||{},data={};
    for(const k of fields){
      if(file==='postulaciones'&&k==='discord'){data.discord=req.discordUser.username;continue;}
      if(typeof b[k]!=='string'||!b[k].trim()||b[k].length>3000)return res.status(400).json({error:'Completa el campo: '+k});
      data[k]=b[k].trim();
    }
    if(!/^\d{1,2}$/.test(data.edad)||Number(data.edad)<1)return res.status(400).json({error:'Edad inválida'});
    if(file==='postulaciones'){
      if(!/^\S+@\S+\.\S+$/.test(data.email)||!['SI','NO'].includes(data.dispuesto))return res.status(400).json({error:'Correo o disponibilidad inválidos'});
      if(data.discord.length<2||data.discord.length>100)return res.status(400).json({error:'Introduce un usuario de Discord válido (2–100 caracteres).'});
    }else if(!/^\d{1,3}$/.test(data.edadPersonaje)||Number(data.edadPersonaje)<18||Number(data.edadPersonaje)>120){
      return res.status(400).json({error:'Tu personaje debe tener entre 18 y 120 años (normativa 6.4)'});
    }
    const item={...data,discordId:req.discordUser.id,id:crypto.randomUUID(),status:'pendiente',date:new Date().toISOString()};
    const all=read(file);all.unshift(item);save(file,all);log('Nueva solicitud '+label,'Portal público',item.id);
    res.status(201).json({id:item.id});
  });
  app.get(routes,auth,permit(permission+'.read'),(req,res)=>res.json(read(file).map(x=>({...x,discordDeliveryConfigured:Boolean(discordBotToken)}))));
  app.put(routes.map(p=>p+'/:id'),auth,permit(permission+'.review'),(req,res)=>{
    const all=read(file),item=all.find(x=>x.id===req.params.id);
    if(!item)return res.status(404).json({error:'Solicitud no encontrada'});
    if(!['pendiente','aceptada','rechazada'].includes(req.body?.status))return res.status(400).json({error:'Estado inválido'});
    {
      if(item.notification?.state==='processing')return res.status(409).json({error:'Espera a que termine la entrega en Discord.'});
      if(item.status===req.body.status)return res.status(409).json({error:'La solicitud ya tiene este estado. Usa Reintentar Discord si falló la entrega.'});
      if(req.body.message!==undefined&&(typeof req.body.message!=='string'||req.body.message.length>1200))return res.status(400).json({error:'El mensaje debe tener hasta 1200 caracteres.'});
      if(req.body.status==='pendiente'){delete item.reviewMessage;delete item.notification}
      else{
        item.reviewMessage=(req.body.message||'').trim();
        item.notification=wlNotification(item,req.body.status,file);
      }
    }
    item.status=req.body.status;item.reviewedBy=req.actor.username;item.reviewedAt=new Date().toISOString();
    {
      item.reviewedByDiscordId=discordSession(req)?.id;
      const profile=read('discordProfiles').find(x=>x.id===item.discordId);
      if(profile){item.discordUsername=profile.username;item.discordAvatar=trustedAvatar(profile.avatarUrl)}
    }
    save(file,all);log(label+' '+item.status,req.actor.username,item.id,item.reviewMessage||null);res.json(item);
  });
  app.delete(routes.map(p=>p+'/:id'),auth,permit(permission+'.delete'),(req,res)=>{
    const all=read(file),target=all.find(x=>x.id===req.params.id);
    if(target?.notification?.state==='processing')return res.status(409).json({error:'Espera a que termine la entrega en Discord.'});
    const next=all.filter(x=>x.id!==req.params.id);
    if(next.length===all.length)return res.status(404).json({error:'Solicitud no encontrada'});
    save(file,next);log(label+' eliminada',req.actor.username,req.params.id);res.json({ok:true});
  });
}
formRoutes({routes:['/api/postulaciones','/api/tcc/postulaciones'],postPath:'/api/postulaciones',file:'postulaciones',fields:staffFields,permission:'applications',openKey:'staffOpen',label:'Staff'});
formRoutes({routes:['/api/whitelist','/api/tcc/whitelist'],postPath:'/api/whitelist',file:'whitelist',fields:whitelistFields,permission:'whitelist',openKey:'whitelistOpen',label:'Whitelist'});

for(const [file,permission,routes] of [
  ['whitelist','whitelist',['/api/whitelist/:id/notify','/api/tcc/whitelist/:id/notify']],
  ['postulaciones','applications',['/api/postulaciones/:id/notify','/api/tcc/postulaciones/:id/notify']]
]){
  app.put(routes,auth,permit(permission+'.review'),limit('notify-retry',20,60000),(req,res)=>{
    const rows=read(file),item=rows.find(x=>x.id===req.params.id),n=item?.notification;
    if(!item)return res.status(404).json({error:'Solicitud no encontrada'});
    if(!['aceptada','rechazada'].includes(item.status)||!isDiscordId(item.discordId))return res.status(409).json({error:'La solicitud no tiene una decisión y una cuenta de Discord verificadas.'});
    if(!discordBotToken)return res.status(503).json({error:'Falta configurar DISCORD_BOT_TOKEN en las variables de entorno.'});
    if(!n){
      if(req.body?.message!==undefined&&(typeof req.body.message!=='string'||req.body.message.length>1200))return res.status(400).json({error:'El mensaje debe tener hasta 1200 caracteres.'});
      if(req.body?.message!==undefined)item.reviewMessage=req.body.message.trim();
      item.notification=wlNotification(item,item.status,file);
      save(file,rows);log('Aviso Discord de decisión anterior',req.actor.username,item.id,item.reviewMessage||null);return res.json(item);
    }
    if(!n.steps)return res.status(409).json({error:'Esta solicitud no tiene una notificación vinculada.'});
    if(n.state==='processing'||n.state==='queued')return res.status(409).json({error:'La entrega sigue en curso.'});
    const retry=n.steps.filter(x=>['failed','unknown'].includes(x.state));
    if(!retry.length)return res.status(409).json({error:'Todas las acciones ya están completadas.'});
    for(const step of retry){step.state='queued';delete step.error;delete step.finishedAt}
    updateNotificationState(n);save(file,rows);log('Reintento de entrega Discord',req.actor.username,item.id);res.json(item);
  });
}
for(const [file,permission,routes] of [
  ['whitelist','whitelist',['/api/whitelist/:id/publish','/api/tcc/whitelist/:id/publish']],
  ['postulaciones','applications',['/api/postulaciones/:id/publish','/api/tcc/postulaciones/:id/publish']]
]){
  app.put(routes,auth,permit(permission+'.review'),limit('application-publish',20,60000),(req,res)=>{
    const rows=read(file),item=rows.find(x=>x.id===req.params.id);
    if(!item)return res.status(404).json({error:'Solicitud no encontrada'});
    if(item.status!=='aceptada'||!isDiscordId(item.discordId))return res.status(409).json({error:'Solo se publican solicitudes aceptadas con Discord verificado.'});
    if(!discordBotToken)return res.status(503).json({error:'Falta DISCORD_BOT_TOKEN en Render.'});
    if(item.notification?.steps?.some(x=>x.kind==='channel'))return res.status(409).json({error:'Registro ya creado. Reintenta si la entrega falló.'});
    if(item.notification?.state==='processing')return res.status(409).json({error:'Espera a que termine la entrega actual.'});
    const profile=read('discordProfiles').find(x=>x.id===item.discordId);
    if(profile){item.discordUsername=profile.username;item.discordAvatar=trustedAvatar(profile.avatarUrl)}
    if(!item.notification?.steps)item.notification={id:crypto.randomUUID(),state:'queued',steps:[],createdAt:new Date().toISOString()};
    item.notification.steps.push({kind:'channel',state:'queued'});
    updateNotificationState(item.notification);save(file,rows);log('Publicación manual de registro '+(file==='whitelist'?'Whitelist':'Staff'),req.actor.username,item.id);res.json(item);
  });
}
const sanctionTable = [
 ['dm','DM (Deathmatch)',150,0,0],['pg','PG',150,0,0],['robo-zs','Robar en zona segura',200,0,0],['mg','MG',200,0,0],
 ['vdv','No valorar vida',250,0,0],['ck-car','Car Kill',100,0,0],['agresivo-zs','Rol agresivo en zona segura',175,0,0],
 ['bug','Abusar de un bug',0,48,0],['matar-zs','Matar en zona segura',200,0,0],['choque','No rolear choque',50,0,0],
 ['animacion','Abusar de una animación',150,0,0],['matar-motivo','Matar sin motivo',160,0,0],['muerto','Hablar muerto',100,0,0],
 ['evadir','Evadir rol',250,0,0],['forzar','Forzar rol',250,0,0],['cortar','Cortar rol',200,0,0],
 ['sexual','Roles sexuales sin consentimiento',0,48,0],['ooc','Hablar OOC',180,0,0],['servicios','Robar vehículos de servicios',100,0,0],
 ['respeto-staff','Faltarle el respeto a un Staff',150,0,0],['racismo','Racismo',150,0,0],
 ['comando','Abuso de comando',0,0,1],['respeto-admin','Falta de respeto entre administradores',0,0,1],['malas-palabras','Malas palabras',0,0,1]
].map(([id,label,community,banHours,strikes])=>({id,label,community,banHours,strikes,category:strikes?'grave':'general',optionalBan:id==='racismo'?48:0,note:id==='malas-palabras'?'Ya sea dirigidas a un miembro del equipo administrativo o a un usuario.':id==='racismo'?'Puede conllevar baneo de 48 horas, dependiendo del caso.':id==='bug'?'2 días de baneo.':''}));
app.get('/api/tcc/sanctions/catalog',auth,permit('sanctions.read'),(req,res)=>res.json(sanctionTable));
app.get('/api/tcc/sanctions',auth,permit('sanctions.read'),(req,res)=>res.json(read('sanctions')));
app.post('/api/tcc/sanctions',auth,permit('sanctions.write'),(req,res)=>{
  const {playerId,playerName,rule,reason,extraBan=false}=req.body||{};
  if(typeof playerId!=='string'||!playerId.trim()||playerId.length>100||typeof playerName!=='string'||!playerName.trim()||playerName.length>100||typeof reason!=='string'||!reason.trim()||reason.length>3000||typeof extraBan!=='boolean')return res.status(400).json({error:'ID, nombre y justificación son obligatorios.'});
  const sanction=sanctionTable.find(x=>x.id===rule);
  if(!sanction||extraBan&&!sanction.optionalBan)return res.status(400).json({error:'Sanción inválida'});
  const row={id:crypto.randomUUID(),playerId:playerId.trim(),playerKey:norm(playerId),playerName:playerName.trim(),rule:sanction.id,label:sanction.label,community:sanction.community,banHours:sanction.banHours+(extraBan?sanction.optionalBan:0),strikes:sanction.strikes,reason:reason.trim(),status:'activa',actor:req.actor.username,date:new Date().toISOString()};
  const entries=read('sanctions');entries.unshift(row);save('sanctions',entries);log('Sanción registrada',req.actor.username,row.id,row.playerId+' · '+row.label);res.status(201).json(row);
});
app.put('/api/tcc/sanctions/:id',auth,permit('sanctions.write'),(req,res)=>{
  const entries=read('sanctions'),row=entries.find(x=>x.id===req.params.id),{status,reason}=req.body||{};
  if(!row)return res.status(404).json({error:'Sanción no encontrada'});
  if(!['cumplida','anulada','activa'].includes(status)||typeof reason!=='string'||!reason.trim()||reason.length>1000)return res.status(400).json({error:'Estado y justificación obligatorios.'});
  if(row.status===status)return res.status(409).json({error:'La sanción ya tiene ese estado.'});
  row.history=(row.history||[]).concat({from:row.status,to:status,reason:reason.trim(),actor:req.actor.username,date:new Date().toISOString()});
  row.status=status;save('sanctions',entries);log('Sanción '+status,req.actor.username,row.id,row.playerId+' · '+reason.trim());res.json(row);
});
app.get(['/api/logs','/api/tcc/logs'],auth,permit('logs.read'),(req,res)=>res.json(read('logs')));
app.delete(['/api/logs','/api/tcc/logs'],auth,permit('logs.clear'),(req,res)=>{
  // Keep an audit marker so clearing cannot silently erase who did it.
  save('logs',[{id:crypto.randomUUID(),action:'Historial de logs limpiado',actor:req.actor.username,date:new Date().toISOString()}]);
  res.json({ok:true});
});

app.get('/api/tcc/accounts',auth,ownerOnly,(req,res)=>res.json([profile(owner),...read('accounts').map(profile)]));
app.post('/api/tcc/accounts',auth,ownerOnly,(req,res)=>{
  const {username,password,permissions:p}=req.body||{};
  if(!validUsername(username)||!validPassword(password)||!validPermissions(p))return res.status(400).json({error:'Usuario (3–32 caracteres), contraseña (8–128) o permisos inválidos.'});
  const all=read('accounts');
  if(norm(username)===norm(ownerUser)||all.some(a=>norm(a.username)===norm(username)))return res.status(409).json({error:'Ese usuario ya existe.'});
  const a={id:crypto.randomUUID(),username,role:'staff',permissions:permissions(p),enabled:true,version:1,createdAt:new Date().toISOString(),...passwordHash(password)};
  all.push(a);save('accounts',all);log('Cuenta creada',req.actor.username,a.id,a.username);
  res.status(201).json(profile(a));
});
app.put('/api/tcc/accounts/:id',auth,ownerOnly,(req,res)=>{
  if(req.params.id==='owner')return res.status(403).json({error:'La cuenta propietaria se configura en el entorno.'});
  const all=read('accounts'),a=all.find(x=>x.id===req.params.id);
  if(!a)return res.status(404).json({error:'Cuenta no encontrada'});
  const b=req.body||{};
  if(b.permissions!==undefined&&!validPermissions(b.permissions))return res.status(400).json({error:'Permisos inválidos'});
  if(b.enabled!==undefined&&typeof b.enabled!=='boolean')return res.status(400).json({error:'Estado inválido'});
  if(b.password!==undefined&&!validPassword(b.password))return res.status(400).json({error:'La contraseña debe tener entre 8 y 128 caracteres.'});
  const changes=[];
  if(b.permissions!==undefined){a.permissions=permissions(b.permissions);changes.push('permisos actualizados')}
  if(b.enabled!==undefined){a.enabled=b.enabled;changes.push(a.enabled?'cuenta habilitada':'cuenta deshabilitada')}
  if(b.password!==undefined){Object.assign(a,passwordHash(b.password));changes.push('contraseña restablecida')}
  if(!changes.length)return res.status(400).json({error:'No hay cambios'});
  a.version++;save('accounts',all);log('Cuenta actualizada',req.actor.username,a.id,a.username+' · '+changes.join(', '));
  res.json(profile(a));
});
app.delete('/api/tcc/accounts/:id',auth,ownerOnly,(req,res)=>{
  if(req.params.id==='owner')return res.status(403).json({error:'No se puede eliminar al propietario.'});
  const all=read('accounts'),a=all.find(x=>x.id===req.params.id);
  if(!a)return res.status(404).json({error:'Cuenta no encontrada'});
  save('accounts',all.filter(x=>x.id!==a.id));log('Cuenta eliminada',req.actor.username,a.id,a.username);
  res.json({ok:true});
});

app.get('/health',async(req,res)=>{try{if(pool)await pool.query('SELECT 1');res.json({ok:true,storage:pool?'postgres':'local'})}catch(err){safeDbError(err);res.status(503).json({ok:false,storage:'postgres'})}});
app.get('/thecity/admin',(req,res)=>res.redirect(301,'/thecity/tcc'));
app.get('/thecity/acceso',(req,res)=>{
  res.set('Cache-Control','no-store');
  if(discordSession(req)&&!req.query.error)return res.redirect(safeDestination(req.query.next));
  res.sendFile(path.join(publicDir,'acceso.html'));
});
for(const [route,file] of Object.entries(portalRoutes)){
  app.get(route,(req,res)=>{
    res.set('Cache-Control','private, no-store');
    if(!discordSession(req))return res.redirect(gateUrl(route));
    res.sendFile(path.join(publicDir,file+'.html'));
  });
}
for(const asset of ['banner-navidad.png','banner-navidad.gif','logo-navidad.png','logo-navidad.gif','bubalu.webp','brayan.webp','x3.webp','robert.webp','blacky.webp','mafia.webp','amerika.webp','panama.webp','policia.webp','ems.webp','ilegal.webp'])
  app.get('/'+asset,(req,res)=>res.sendFile(path.join(publicDir,asset),err=>{if(err&&!res.headersSent)res.sendStatus(404)}));
app.use((req,res)=>res.status(404).json({error:'Ruta no encontrada'}));
app.use((err,req,res,next)=>{
  console.error(err.message);
  if(res.headersSent)return next(err);
  res.status(err.status===400?400:err.status===413?413:500).json({error:'No se pudo procesar la solicitud'});
});
async function main(){
  try{await initStorage();startWlWorker();app.listen(process.env.PORT||3000,'0.0.0.0',()=>console.log('TCC iniciado'));if(!process.env.TCC_PASSWORD)console.warn('Configura TCC_PASSWORD antes de publicar la web.')}
  catch(err){safeDbError(err);console.error('No se pudo iniciar el almacenamiento. Verifica DATABASE_URL y el certificado de Supabase.');if(pool)await pool.end().catch(()=>{});process.exit(1)}
}
main();
