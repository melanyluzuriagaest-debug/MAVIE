# MAVIE — versión web instalable para Android y iPhone

Esta entrega conserva la aplicación Flask original y añade los cambios solicitados:

- La entrada y el registro llevan al apartado **Inicio**.
- En **Notas e ideas** se puede cancelar la creación y volver a abrir el formulario con **Nueva nota**.
- La cámara solicita permiso desde el navegador, permite alternar cámara frontal/trasera y se detiene al salir de la página.
- Se completa el manifiesto PWA con iconos y metadatos para iPhone/iPad.

## Importante: cómo se instala en ambos sistemas

Esta versión está preparada como **PWA** (aplicación web instalable), no como APK nativo. Es la opción más sencilla para ofrecer la misma aplicación en Android y iPhone sin mantener dos proyectos móviles.

La aplicación debe publicarse en una dirección HTTPS real. La cámara (`getUserMedia`) no funciona de forma fiable desde una dirección HTTP de red local ni desde `127.0.0.1` visto desde otro dispositivo. `HTTPS_ENABLED=true` solo marca la cookie como segura; no crea HTTPS. Configura HTTPS en el servidor/proxy donde publiques Flask.

### Android
1. Abre la dirección HTTPS de MAVIE en Chrome.
2. En el menú del navegador elige **Instalar aplicación** o **Añadir a pantalla de inicio**.
3. Abre MAVIE desde el icono y acepta el permiso de cámara cuando lo solicite.

### iPhone/iPad
1. Abre la dirección HTTPS de MAVIE en Safari.
2. Pulsa **Compartir** y luego **Añadir a pantalla de inicio**.
3. Abre MAVIE desde el nuevo icono y acepta el permiso de cámara.

En iOS la instalación de PWA se realiza desde Safari; no se instala un APK. Las notificaciones web en iOS tienen requisitos y limitaciones propios, pero no son necesarias para la cámara.

## Instalación en Linux/Ubuntu

Desde la carpeta del proyecto:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edita `.env` y coloca una clave secreta aleatoria en `FLASK_SECRET_KEY`. Para pruebas locales, puedes usar `HTTPS_ENABLED=false`; la cámara solo estará disponible en localhost o cuando uses HTTPS.

Ejecuta para desarrollo local:

```bash
python app.py
```

Para producción, configura un servidor WSGI (por ejemplo Gunicorn) detrás de un proxy HTTPS y ejecuta:

```bash
gunicorn --workers 2 --bind 127.0.0.1:8000 app:app
```

No expongas el servidor de desarrollo de Flask directamente a Internet. Protege también la carpeta de base de datos y las carpetas `uploads` e `instant_uploads` con copias de seguridad periódicas.

## Primera ejecución

La base de datos se crea con `init_db()` al iniciar `app.py`. No borres la base de datos existente si ya contiene cuentas, notas o fotografías.


## Publicación en Railway (con almacenamiento persistente)

Este proyecto puede desplegarse desde un repositorio GitHub. En Railway, crea un servicio desde el repositorio y genera un dominio público. Añade un Volume al servicio con mount path `/data` y configura estas variables: `DATA_DIR=/data`, `DATABASE_PATH=/data/vinculo_pareja.db`, `HTTPS_ENABLED=true` y `FLASK_SECRET_KEY` con una clave aleatoria segura. El `Procfile` inicia Gunicorn usando el puerto asignado por la plataforma.

El volumen es importante: conserva la base SQLite y las fotografías (`uploads` e `instant_uploads`) entre despliegues. No subas `.env`, archivos `.db`, ni carpetas con fotos o datos personales a un repositorio público. Antes de migrar una instalación existente, realiza una copia de seguridad de su base de datos y de ambas carpetas de imágenes.
