'use strict';

const express = require('express');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const app = express();
const dir = path.resolve(process.env.DATA_DIR || path.join(__dirname,'data'));
const publicDir = path.join(__dirname,'public');
const secret = process.env.TCC_SECRET || crypto.randomBytes(32).toString('hex');
const ownerUser = process.env.TCC_USER || 'Mafia';
const ownerPassword = process.env.TCC_PASSWORD || '0111';
const allPermissions = ['applications.read','applications.review','applications.delete','config.write','logs.read','logs.clear'];
const owner = { id:'owner', username:ownerUser, role:'owner', permissions:allPermissions, enabled:true, version:1 };
const norm = s => String(s).trim().toLowerCase();
const equal = (a,b) => crypto.timingSafeEqual(crypto.createHash('sha256').update(String(a)).digest(),crypto.createHash('sha256').update(String(b)).digest());
const sign = s => crypto.createHmac('sha256',secret).update(s).digest('base64url');

fs.mkdirSync(dir,{recursive:true,mode:0o700});
function save(name,value) {
  const target = path.join(dir,name+'.json');
  const tmp = target+'.'+crypto.randomUUID()+'.tmp';
  try {
    fs.writeFileSync(tmp,JSON.stringify(value,null,2),{mode:0o600,flag:'wx',flush:true});
    fs.renameSync(tmp,target);
  } finally { if(fs.existsSync(tmp)) fs.unlinkSync(tmp); }
}
function read(name) { return JSON.parse(fs.readFileSync(path.join(dir,name+'.json'),'utf8')); }
for(const [name,value] of Object.entries({config:{staffOpen:true},postulaciones:[],logs:[],accounts:[]}))
  if(!fs.existsSync(path.join(dir,name+'.json'))) save(name,value);
function log(action,actor='Sistema',target=null,detail=null) {
  const logs=read('logs');
  logs.unshift({id:crypto.randomUUID(),action,actor,target,detail,date:new Date().toISOString()});
  save('logs',logs.slice(0,3000));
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
  return [...set];
}

app.disable('x-powered-by');
if(process.env.RENDER) app.set('trust proxy',1);
app.use((req,res,next)=>{
  res.set({
    'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer',
    'Content-Security-Policy':"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
  });
  let p; try {p=decodeURIComponent(req.path)} catch {return res.sendStatus(400)}
  if(/(?:^|\/)\.|(?:^|\/)data(?:\/|$)|\.(?:json|js|env)(?:\/|$)/i.test(p)) return res.sendStatus(403);
  if(p.startsWith('/api/') || p==='/thecity/tcc') res.set('Cache-Control','no-store');
  next();
});
app.use(express.json({limit:'32kb'}));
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
const revoked=new Map();
function auth(req,res,next){
  let v,a;
  try {
    const header=req.get('Authorization')||'';
    if(!header.startsWith('Bearer ')) throw Error();
    const [p,s,...rest]=header.slice(7).split('.');
    if(!p||!s||rest.length||!equal(sign(p),s)) throw Error();
    v=JSON.parse(Buffer.from(p,'base64url'));
    if(!v.exp||v.exp<=Date.now()||!v.jti||revoked.has(v.jti)) throw Error();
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

app.post(['/api/auth/login','/api/tcc/login'],limit('login',8,900000),(req,res)=>{
  const {username,password}=req.body||{};
  if(typeof username!=='string'||typeof password!=='string'||username.length>100||password.length>128)
    return res.status(400).json({error:'Credenciales inválidas'});
  const a=norm(username)===norm(ownerUser)?owner:read('accounts').find(x=>norm(x.username)===norm(username));
  if(!a||!a.enabled||!verifyPassword(password,a)){
    log('Inicio de sesión fallido','Usuario no autenticado',null,username.replace(/[\r\n\t]/g,' ').slice(0,100));
    return res.status(401).json({error:'Credenciales incorrectas o cuenta deshabilitada'});
  }
  const payload={sub:a.id,ver:a.version,exp:Date.now()+3600000,jti:crypto.randomUUID()};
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

app.get('/api/config',(req,res)=>res.json(read('config')));
app.put('/api/config',auth,permit('config.write'),(req,res)=>{
  if(typeof req.body?.staffOpen!=='boolean')return res.status(400).json({error:'Estado inválido'});
  save('config',{staffOpen:req.body.staffOpen});
  log(req.body.staffOpen?'Convocatoria abierta':'Convocatoria cerrada',req.actor.username);
  res.json(read('config'));
});

const apps=['/api/postulaciones','/api/tcc/postulaciones'];
app.post('/api/postulaciones',limit('apply',3,3600000),(req,res)=>{
  if(!read('config').staffOpen)return res.status(409).json({error:'Convocatoria cerrada'});
  const b=req.body||{},fields=['discord','email','edad','horas','motivacion','experiencia','reportes','normas'];
  const data={};
  for(const k of fields){
    if(typeof b[k]!=='string'||!b[k].trim()||b[k].length>3000)return res.status(400).json({error:'Campo inválido: '+k});
    data[k]=b[k].trim();
  }
  if(!/^\S+@\S+\.\S+$/.test(data.email)||!/^\d{1,2}$/.test(data.edad)||Number(data.edad)<1)
    return res.status(400).json({error:'Correo o edad inválidos'});
  const item={...data,id:crypto.randomUUID(),status:'pendiente',date:new Date().toISOString()};
  const all=read('postulaciones');all.unshift(item);save('postulaciones',all);
  log('Nueva postulación','Portal público',item.id);
  res.status(201).json({id:item.id});
});
app.get(apps,auth,permit('applications.read'),(req,res)=>res.json(read('postulaciones')));
app.put(apps.map(p=>p+'/:id'),auth,permit('applications.review'),(req,res)=>{
  const all=read('postulaciones'),item=all.find(x=>x.id===req.params.id);
  if(!item)return res.status(404).json({error:'Solicitud no encontrada'});
  if(!['pendiente','aceptada','rechazada'].includes(req.body?.status))return res.status(400).json({error:'Estado inválido'});
  item.status=req.body.status;item.reviewedBy=req.actor.username;item.reviewedAt=new Date().toISOString();
  save('postulaciones',all);log('Postulación '+item.status,req.actor.username,item.id);
  res.json(item);
});
app.delete(apps.map(p=>p+'/:id'),auth,permit('applications.delete'),(req,res)=>{
  const all=read('postulaciones'),next=all.filter(x=>x.id!==req.params.id);
  if(next.length===all.length)return res.status(404).json({error:'Solicitud no encontrada'});
  save('postulaciones',next);log('Postulación eliminada',req.actor.username,req.params.id);res.json({ok:true});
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

app.get('/health',(req,res)=>res.json({ok:true}));
app.get('/thecity/admin',(req,res)=>res.redirect(301,'/thecity/tcc'));
for(const [route,file] of Object.entries({'/':'index','/thecity':'index','/thecity/postular':'postular','/thecity/whitelist':'whitelist','/thecity/normativa':'normativa','/thecity/equipo':'equipo','/thecity/tcc':'tcc'}))
  app.get(route,(req,res)=>res.sendFile(path.join(publicDir,file+'.html')));
for(const asset of ['banner-navidad.png','banner-navidad.gif','logo-navidad.png','logo-navidad.gif'])
  app.get('/'+asset,(req,res)=>res.sendFile(path.join(publicDir,asset),err=>{if(err&&!res.headersSent)res.sendStatus(404)}));
app.use((req,res)=>res.status(404).json({error:'Ruta no encontrada'}));
app.use((err,req,res,next)=>{
  console.error(err.message);
  if(res.headersSent)return next(err);
  res.status(err.status===400?400:err.status===413?413:500).json({error:'No se pudo procesar la solicitud'});
});
app.listen(process.env.PORT||3000,'0.0.0.0',()=>console.log('TCC iniciado'));
if(!process.env.TCC_PASSWORD)console.warn('Configura TCC_PASSWORD antes de publicar la web.');
