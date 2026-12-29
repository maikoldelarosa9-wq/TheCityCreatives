# TheCityCreatives

## Local
Instala Node.js 26, ejecuta `npm install` y `node server.js`. Abre http://localhost:3000. Panel privado: http://localhost:3000/thecity/tcc. Credenciales locales iniciales: Mafia / 0111. Para usar .env, copia .env.example a .env, cambia los secretos y ejecuta `node --env-file=.env server.js`.

## Render
Sube el contenido del proyecto a GitHub. En Render crea un Blueprint desde el repositorio para usar render.yaml, o configura un Web Service con npm install y node server.js. Usa un disco persistente montado en /var/data y DATA_DIR=/var/data. El disco requiere un plan de pago. Sin disco los datos pueden perderse al desplegar o reiniciar. Usa una sola instancia. Configura TCC_PASSWORD con una contraseña fuerte y TCC_SECRET con un secreto aleatorio. No publiques .env ni datos reales. El token dura una hora y se guarda solo en memoria del navegador. El límite de intentos es por IP y se reinicia al reiniciar el proceso.

## Personalización
El logo animado y el banner animado originales están incluidos en public/logo-navidad.gif y public/banner-navidad.gif. El proyecto sirve copias locales, sin depender de Discord. También incluye versiones PNG estáticas para la preferencia de movimiento reducido y la ruta compatible /banner-navidad.png. Normativa y equipo contienen textos provisionales. Las solicitudes se guardan en el panel, no se envían por correo ni Discord. Haz copias de seguridad del disco. Las escrituras son atómicas por archivo, no transacciones entre archivos.
