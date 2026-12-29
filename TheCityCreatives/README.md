# TheCityCreatives v3.0.1
Portal navideño con nieve animada, GIF originales, formularios Staff y Whitelist, normativa por categorías, equipo, Discords oficiales y panel unificado de Staff.

## Actualización en GitHub y Render
1. Descomprime este ZIP y reemplaza el contenido en la misma carpeta de tu repositorio (sin crear TheCityCreatives/TheCityCreatives).
2. No publiques ni sobrescribas datos reales, contraseñas ni archivos .env. El servidor crea automáticamente los JSON que falten. Conserva los datos persistentes actuales.
3. En Render, usa Runtime Node, branch main, Root Directory TheCityCreatives (si package.json está ahí; si está directamente en la raíz, déjalo vacío), Build Command npm install, Start Command node server.js, Health Check Path /health.
4. En Environment define TCC_USER=MAFIA, TCC_PASSWORD (contraseña segura) y TCC_SECRET (secreto aleatorio largo). Si quieres usar la contraseña solicitada 01, introdúcela como valor de TCC_PASSWORD, no en GitHub; es insegura y no se recomienda para un sitio público. En Render, si TCC_PASSWORD no está definido, la cuenta propietaria se deshabilita; el portal sigue funcionando y el login indica cómo activar la cuenta. Si ya existe TCC_PASSWORD con un valor anterior, edítalo en Environment; el valor del entorno siempre prevalece. No pongas comillas en los campos de Render. Guarda y redespliega. El propietario local, sin variables ni Render, es MAFIA / 01 solo para pruebas.
5. Pulsa Manual Deploy > Deploy latest commit si no hay despliegue automático.
6. Configura disco persistente en /var/data y DATA_DIR=/var/data (plan de pago compatible). Sin disco persistente, los datos de solicitudes, cuentas, configuración y sanciones pueden perderse en reinicios o despliegues. Haz copia antes de actualizar. Usa una sola instancia.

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
Los archivos de datos se guardan mediante escrituras atómicas por archivo; no constituyen una base de datos transaccional.
