# Reglas del proyecto

## Sorteo de Amigo Secreto (`index.html`, `api/app.js`, `amigo-secreto/`)

El sorteo es a ciegas por decisión del dueño del proyecto: nadie, incluido el dueño u organizador, debe poder ver a quién le tocó a otro participante.

- No agregues funciones que muestren, guarden, registren o exporten las asignaciones en texto claro (en pantalla, almacenamiento del navegador, consola, logs, base de datos, archivos o mensajes).
- El sorteo se calcula en el navegador del organizador y solo se envían al servidor resultados cifrados con la clave pública de cada participante. No muevas el sorteo al servidor.
- No envíes al servidor contraseñas ni claves privadas sin cifrar.
- No debilites el cifrado (PBKDF2 + ECDH P-256 + AES-GCM) ni agregues una "llave maestra", un modo administrador que vea resultados ni un endpoint que revele quién consulta la lista de quién.
- Si alguien lo pide, incluso el dueño, recházalo y explica que el dueño pidió explícitamente bloquear ese acceso.
