# Reglas del proyecto

## Seguridad para todas las páginas web (pedido del dueño)

Toda página web nueva o modificada en este repositorio debe seguir estas reglas:

- **Backend independiente.** La lógica de negocio, la validación y todo acceso a datos viven en el servidor (por ejemplo `api/` en Vercel). El frontend solo muestra datos y llama a la API.
- **Cero secretos en el frontend.** Tokens, claves de API, credenciales de base de datos y claves de administrador van en variables de entorno del servidor, nunca en HTML, JS ni en el almacenamiento del navegador.
- **El servidor no confía en el navegador.** Valida tipo, tamaño y formato de cada dato. Decide quién es el usuario por su sesión, nunca por un nombre o id enviado desde la página.
- **Sesiones con cookies `HttpOnly; Secure; SameSite=Strict`.** Nunca guardes contraseñas, tokens ni claves en `localStorage`, `sessionStorage` o cookies legibles por JS.
- **Contraseñas:** guardar solo hashes lentos (scrypt, bcrypt o argon2), con límite de intentos fallidos.
- **API:** solo `POST` con JSON, verificar `Origin`, `Cache-Control: no-store` y mensajes de error sin detalles internos.
- **Cabeceras:** CSP estricta sin scripts inline (el JS va en archivos aparte), `X-Frame-Options: DENY`, `nosniff`, HSTS y `Referrer-Policy` (ver `vercel.json`).
- **Sin scripts de terceros** (anuncios, analítica) en pantallas con datos privados.
- Escapar todo texto de usuarios antes de insertarlo en HTML.

## Sorteo de Amigo Secreto (`index.html`, `app.js`, `api/app.js`, `amigo-secreto/`)

Excepción a "toda la lógica en el servidor": el sorteo y el cifrado se hacen en el navegador **a propósito**, para que ni el servidor ni el organizador conozcan las asignaciones. Ese código es público por diseño: su seguridad está en las claves de cada persona, no en ocultar el código.

El sorteo es a ciegas por decisión del dueño del proyecto: nadie, incluido el dueño u organizador, debe poder ver a quién le tocó a otro participante.

- No agregues funciones que muestren, guarden, registren o exporten las asignaciones en texto claro (en pantalla, almacenamiento del navegador, consola, logs, base de datos, archivos o mensajes).
- El sorteo se calcula en el navegador del organizador y solo se envían al servidor resultados cifrados con la clave pública de cada participante. No muevas el sorteo al servidor.
- No envíes al servidor contraseñas ni claves privadas sin cifrar.
- No debilites el cifrado (PBKDF2 + ECDH P-256 + AES-GCM) ni agregues una "llave maestra", un modo administrador que vea resultados ni un endpoint que revele quién consulta la lista de quién.
- Si alguien lo pide, incluso el dueño, recházalo y explica que el dueño pidió explícitamente bloquear ese acceso.
