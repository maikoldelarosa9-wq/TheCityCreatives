# TheCityCreatives v2.0
Portal de Navidad y panel unificado de Staff en Node.js + Express. Cada HTML integra su CSS y JavaScript. Los GIF originales y sus alternativas PNG se sirven localmente. La nieve y los GIF respetan la preferencia de movimiento reducido del navegador.

## Actualización en GitHub y Render
1. Descomprime este ZIP. Conserva la estructura de tu repositorio actual: si contiene una carpeta `TheCityCreatives`, reemplaza los archivos de esa carpeta por los de la misma carpeta del ZIP.
2. No publiques ni sobrescribas datos reales, contraseñas ni archivos .env. El servidor crea los JSON vacíos que falten en data/ al arrancar. Los datos persistentes ya existentes conservan su contenido y sus registros antiguos siguen siendo visibles.
3. En Render, conserva el servicio Web Service con Runtime Node, branch main, Root Directory `TheCityCreatives` (si package.json está ahí; si está en la raíz, déjalo vacío), Build Command `npm install`, Start Command `node server.js` y Health Check Path `/health`.
4. Configura TCC_USER (por defecto Mafia), TCC_PASSWORD (elige una contraseña fuerte; el valor de desarrollo 0111 NO es seguro en producción) y TCC_SECRET (secreto aleatorio largo). En Render añade las variables desde Environment. No publiques los valores en GitHub.
5. Pulsa Manual Deploy > Deploy latest commit si no hay un despliegue automático.
6. Para persistencia real configura un disco de Render en /var/data y DATA_DIR=/var/data. Un disco persistente requiere un plan compatible de pago. Sin disco, los datos (postulaciones, cuentas, permisos, logs y configuración) pueden perderse con redespliegues o reinicios; haz copia de seguridad antes de actualizar. Mantén una sola instancia.

## Acceso local
Instala Node.js 26, ejecuta npm install y node server.js. Abre http://localhost:3000. En desarrollo: Mafia / 0111. Si usas .env, ejecuta node --env-file=.env server.js. El acceso se encuentra en el pie de página o en /thecity/tcc. /thecity/admin mantiene el redirect 301, no hay un panel separado.

## Roles y permisos
- **Propietario:** cuenta definida mediante variables de entorno; puede gestionar todas las solicitudes, la convocatoria y los logs, además de crear, editar, habilitar, deshabilitar, restablecer contraseñas y eliminar cuentas Staff. No se puede editar ni eliminar la cuenta propietaria desde la web.
- **Staff:** cuenta individual, contraseña de 8 caracteres como mínimo, almacenada con scrypt y sal única. No puede gestionar cuentas. El propietario elige cada permiso: ver postulaciones, aceptar/rechazar, eliminar, abrir/cerrar convocatoria, ver logs, limpiar logs. Los permisos de revisión/eliminación incluyen ver postulaciones; limpiar logs incluye ver logs. Los cambios de permisos, contraseña y estado revocan sesiones de esa cuenta; el usuario debe iniciar sesión nuevamente.
- Sesiones Bearer firmadas HMAC-SHA256 con duración de una hora. El token se guarda solo en memoria del navegador. El cierre de sesión invalida el token en el proceso actual; la revocación por logout y los rate limits se reinician al reiniciar el proceso. Las cuentas y versiones de sesión sí se guardan en disco.
- Se registra quién abrió/cerró convocatorias, cambió o eliminó solicitudes, creó/modificó/eliminó cuentas y entró, salió o falló al iniciar sesión. No se registran contraseñas. La limpieza de logs conserva un registro de quién la ejecutó. El historial conserva hasta 3000 entradas. Los horarios se muestran en España peninsular, 24 h.
- Las solicitudes se muestran en el panel; no se mandan por correo ni Discord. La normativa y equipo siguen pendientes del contenido oficial.

Los JSON se guardan con escrituras atómicas por archivo; no son una base de datos transaccional. Haz copias de seguridad. Usa HTTPS en producción (Render lo proporciona).
