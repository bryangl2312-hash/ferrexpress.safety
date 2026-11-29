# Amigo Secreto Toribianitos

Sorteo de amigo secreto a ciegas. Cada persona crea su usuario con su nombre y una contraseña, y escribe sus opciones de regalo. El organizador hace el sorteo y cada persona entra para ver a quién le regala y la lista de esa persona.

- `index.html`: la página (participantes y organizador en `/#admin`).
- `api/app.js`: la API, una función serverless de Vercel que guarda los datos en Upstash Redis.
- `amigo-secreto/index.html`: la versión anterior, que funcionaba sin servidor.

## Publicarlo en Vercel

1. Entra a https://vercel.com e inicia sesión con tu cuenta de GitHub.
2. **Add New… → Project**, elige el repositorio `ferrexpress.safety` y toca **Deploy**. No hace falta cambiar ninguna opción.
3. En el proyecto ve a **Storage → Create Database → Upstash (Redis)**, elige el plan gratuito y conéctalo al proyecto. Vercel agrega las variables `KV_REST_API_URL` y `KV_REST_API_TOKEN`.
4. Ve a **Deployments**, abre el menú `⋯` del último despliegue y toca **Redeploy** para que tome la base de datos.
5. Abre tu link (`https://<tu-proyecto>.vercel.app/#admin`) y crea la clave de organizador. Hazlo antes de compartir el link.

Para cambiar el link, ve a **Settings → Domains** (por ejemplo `amigo-secreto-toribianitos.vercel.app`).

## Privacidad

- La contraseña nunca sale del teléfono. El servidor solo recibe una huella derivada de ella.
- El sorteo se calcula en el navegador del organizador y cada resultado se cierra con la clave de quien regala. La base de datos solo guarda resultados cerrados.
- Al ver su resultado, el teléfono descarga todas las listas de regalos y elige la que le toca, así el servidor no sabe qué lista buscas.
- Recuperación: cada persona recibe un código de 12 caracteres para guardarlo en su WhatsApp. El código cierra una segunda copia de su clave privada en su teléfono, y el servidor solo guarda esa copia cerrada y una huella del código. Con el código se crea una contraseña nueva y se conserva el mismo resultado.
- Límite: con una contraseña corta, alguien con acceso a la base de datos y conocimientos técnicos podría adivinarla probando muchas combinaciones. Una contraseña de 6 caracteres o más lo hace mucho más difícil.
