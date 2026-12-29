# TheCityCreatives v4.0
Portal navideño con nieve animada, GIF originales, formularios Staff y Whitelist, normativa por categorías, equipo, Discords oficiales y panel unificado de Staff.

## Actualización en GitHub y Render
1. Descomprime este ZIP y reemplaza el contenido en la misma carpeta de tu repositorio (sin crear TheCityCreatives/TheCityCreatives).
2. No publiques ni sobrescribas datos reales, contraseñas ni archivos .env. El servidor crea automáticamente los JSON que falten. Conserva los datos persistentes actuales.
3. En Render, usa Runtime Node, branch main, Root Directory TheCityCreatives (si package.json está ahí; si está directamente en la raíz, déjalo vacío), Build Command npm install, Start Command node server.js, Health Check Path /health.
4. En Environment define TCC_USER=MAFIA, TCC_PASSWORD (contraseña segura) y TCC_SECRET (secreto aleatorio largo). Si quieres usar la contraseña solicitada 01, introdúcela como valor de TCC_PASSWORD, no en GitHub; es insegura y no se recomienda para un sitio público. En Render, si TCC_PASSWORD no está definido, la cuenta propietaria se deshabilita; el portal sigue funcionando y el login indica cómo activar la cuenta. Si ya existe TCC_PASSWORD con un valor anterior, edítalo en Environment; el valor del entorno siempre prevalece. No pongas comillas en los campos de Render. Guarda y redespliega. El propietario local, sin variables ni Render, es MAFIA / 01 solo para pruebas.
5. Pulsa Manual Deploy > Deploy latest commit si no hay despliegue automático.
6. Configura DATABASE_URL para usar Supabase (ver instrucciones abajo). Si no está definida, usa JSON local como antes, con riesgo de pérdida en Render gratuito. Haz una copia de los datos actuales antes de actualizar. No se necesitan discos de Render para PostgreSQL.

## Formularios y normativa
Las preguntas Staff y Whitelist son obligatorias; la Whitelist no incluye las respuestas de ejemplo. La edad del personaje es como mínimo 18 según la normativa. Las dos convocatorias se abren/cierran por separado. Se conservan y pueden revisar las solicitudes Staff anteriores. Las solicitudes llegan únicamente al panel; no se envían por correo ni Discord.
La normativa está organizada en ocho categorías. Se consolidaron duplicados de robos y vehículos de organización, se limpiaron marcas de formato, y se indicó que el apartado 10.11 no incluía contenido. La administración debe comprobar el texto y sus posibles contradicciones (por ejemplo, consecuencias por abuso de bugs y otras infracciones) antes de publicarlo. El apartado de sanciones del panel reproduce la tabla que se proporcionó, no resuelve automáticamente esos conflictos.

## Panel de Staff
El acceso se encuentra al pie de página o en /thecity/tcc. /thecity/admin redirige al mismo panel.
El propietario tiene acceso total y puede crear, actualizar, deshabilitar, restablecer contraseñas y eliminar cuentas Staff. Las cuentas tienen permisos separados para Staff, Whitelist, convocatoria, logs y sanciones. Las contraseñas adicionales requieren 8 caracteres como mínimo y se almacenan con scrypt y sal única. Los permisos de actualizar/eliminar incluyen permiso de lectura correspondiente.
Los tokens Bearer HMAC-SHA256 duran una hora; se guardan en memoria del navegador. El cierre de sesión invalida token en el proceso; rate limits y revocación de logout se reinician con el proceso. Los cambios de cuenta y permisos invalidan sesiones anteriores de forma persistente.
Los registros incluyen autor, fecha, acción e identificador de entidad cuando corresponde. No se registran contraseñas. La limpieza de logs conserva marca de auditoría; máximo 3000 entradas. Horas en España peninsular, 24h.

## Sanciones
El catálogo contiene las 21 generales y 3 graves proporcionadas. Permite registrar un ID estable de jugador, nombre, infracción, justificación y medida; en racismo, 48 horas de baneo opcionales. Los totales activos se separan por comunitarias, horas de baneo y Strikers; historial contabiliza todas las sanciones no anuladas. Usa siempre el mismo ID fijo para un jugador. El Staff puede marcar cumplidas, anular y reactivar con una justificación registrada y una auditoría. Tres sanciones iguales generan aviso para revisión, no castigo automático. La web no ejecuta sanciones en MTA ni crea bans en Discord.
Sin DATABASE_URL, los archivos locales tienen escrituras atómicas por archivo. Con DATABASE_URL, la aplicación usa PostgreSQL y una transacción por operación API de escritura, con bloqueo ordenado de los documentos antes de modificar. No se cambia a JSON local si el motor PostgreSQL falla.


## Conectar Supabase (recomendado para Render Free)

1. Inicia sesión en https://supabase.com/dashboard y crea un proyecto llamado TheCityCreatives, elige una contraseña segura para la base de datos y guárdala. Elige una región cercana a la de Render.
2. Dentro del proyecto, pulsa Connect y selecciona Session pooler (puerto 5432, compatible con IPv4). Copia la URI de PostgreSQL, reemplaza [YOUR-PASSWORD] por la contraseña de la base de datos (si contiene símbolos reservados como @, :, /, #, %, codifica el componente de contraseña con URL encoding). No uses la API URL ni la anon key.
3. En tu servicio Render abre Environment > Add variable y crea DATABASE_URL con esa URI completa. No la pongas en GitHub, HTML o chats. Conserva TCC_USER, TCC_PASSWORD y, si ya lo definiste, TCC_SECRET. Un TCC_SECRET fuerte y estable evita invalidar sesiones por reinicios.
4. Sube esta versión v4 a GitHub y desplega en Render. Para evitar un despliegue intermedio en local sin DB, puedes desactivar auto-deploy temporalmente y después realizar un único despliegue cuando estén el código y la variable. La primera ejecución crea automáticamente el esquema privado tcc_private y la tabla documents, con los seis documentos: config, postulaciones, whitelist, sanctions, logs y accounts. No es necesario ejecutar SQL manualmente.
5. Abre https://thecitycreatives.onrender.com/health. Debe indicar {"ok":true,"storage":"postgres"}. Cuando dice storage:local, aún no está conectada. El portal conserva el panel y todas las rutas.
6. En Supabase, puedes consultar los nombres y fechas de actualización sin ver datos personales con:
   SELECT name, updated_at FROM tcc_private.documents ORDER BY name;
   No habilites la API pública para el esquema tcc_private. Las tablas usan RLS sin políticas públicas, y se revocan permisos de roles públicos.

La app usa TLS con verificación de certificado. Si los logs de Render indican problema de confianza del certificado, descarga el certificado raíz desde Database Settings de Supabase, pega el PEM completo en una variable DATABASE_CA (no desactives TLS). Para pruebas de PostgreSQL en localhost solamente, DATABASE_SSL=false permite una conexión local sin TLS. Si DATABASE_URL es inválida o el motor falla, el despliegue o los endpoints fallan explícitamente; no se guardan datos en una ubicación alternativa silenciosa.
IMPORTANTE: los datos JSON existentes en el directorio DATA_DIR se importan una sola vez, cuando todavía no existen los documentos de PostgreSQL. No se sobreescriben datos ya presentes. Render gratuito puede eliminar el filesystem anterior al desplegar, por lo que no se garantiza recuperar datos que actualmente solo existen en la instancia gratuita. Si ya hay solicitudes, cuentas o sanciones importantes, realiza una copia antes de desplegar; no borres la versión anterior hasta resolver la migración.
Los proyectos gratuitos de Supabase pueden pausarse por inactividad y tienen límites; puedes reanudarlos desde el dashboard. Guarda copias de seguridad periódicas.

## V5 — Discord
Configura las tres variables DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET y DISCORD_REDIRECT_URI en Render.
Registra exactamente el redirect /api/auth/discord/callback de tu dominio en Discord Developer Portal. Mantén Public Client desactivado. El login usa el scope identify, no solicita correo ni mensajes. El perfil público está en /thecity/perfil. Staff conserva login y permisos anteriores: Discord no concede permisos administrativos.
Las solicitudes nuevas enviadas con sesión Discord quedan asociadas al ID oficial y su estado aparece en Mi perfil. Las solicitudes anteriores no se atribuyen automáticamente. Se mantiene el mismo almacenamiento PostgreSQL y se añade un documento privado discordProfiles, sin borrar existentes. La cookie de sesión caduca a los 7 días; su firma depende del Client Secret, por lo que rotarlo cierra las sesiones. La foto/nombre se actualizan al iniciar sesión nuevamente. El bot se ejecuta por separado en Wispbyte, no necesita DATABASE_URL ni Client Secret.

## V5.1 — Acceso obligatorio
Todas las rutas del portal, incluida la página de Staff, requieren la sesión Discord. Se redirige a /thecity/acceso y se vuelve a la página solicitada después del OAuth. Staff conserva sus credenciales y permisos: deberá volver a iniciar sesión en el panel y los tokens nuevos quedan vinculados a la identidad Discord actual. Los dos formularios rechazan envíos sin sesión; el servidor toma el nombre de Discord del perfil verificado, no del campo enviado. /health y GET /api/config permanecen públicos para Render y el bot; las imágenes del login también son públicas. No implica que la persona pertenezca a un servidor de Discord específico. Los datos existentes en Supabase se conservan.
