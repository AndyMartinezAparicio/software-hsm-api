# Software HSM

[![CI](https://github.com/AndyMartinezAparicio/software-hsm-api/actions/workflows/ci.yml/badge.svg)](https://github.com/AndyMartinezAparicio/software-hsm-api/actions/workflows/ci.yml)
![Java 17](https://img.shields.io/badge/Java-17-orange)
![Spring Boot 3.5](https://img.shields.io/badge/Spring%20Boot-3.5-6DB33F)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue)](LICENSE)

**Java 17 · Spring Boot · RSA · ECDSA · AES-256-GCM · PKCS#12**

![Software HSM: Swagger UI](docs/images/cover.png)

[Español](#español) · [English](#english) · [Capturas / Screenshots](#capturas--screenshots) · [Demo](#demo) · [API](#api)

## Español

Un HSM (Hardware Security Module) protege claves criptográficas y ejecuta operaciones con ellas dentro de un dispositivo dedicado. Este proyecto reproduce por software el flujo de firma de mi tesis de Ingeniería Informática (CUJAE, 2026). El cliente calcula el hash localmente. El documento se queda en el equipo del cliente y la clave privada permanece en el servicio.

En la defensa usé Spring Boot, PostgreSQL, Keycloak y un cliente Streamlit. Para que la API pueda probarse localmente, esta edición usa un archivo PKCS#12, una API key compartida y Swagger UI. La autenticación por usuario, los roles y la auditoría de la tesis quedan fuera de esta edición.

### Arranque local

Define `HSM_API_KEY` y `HSM_STORE_PASSWORD` con valores aleatorios independientes. Puedes usar el bloque de tu terminal de abajo o rellenar una copia de `.env.example` llamada `.env` para Compose. Conserva la contraseña para volver a abrir el almacén. Con Docker Compose ejecuta `docker compose up --build`. La imagen se construye después de ejecutar las pruebas.

Abre [Swagger UI](http://127.0.0.1:8080/swagger-ui/index.html), pulsa **Authorize** y pega la API key. La documentación se sirve en local. Las operaciones requieren la cabecera `X-API-Key`. Para ejecutar la demo de terminal, usa las variables exportadas en la misma sesión.

### Gestión de claves

- El primer arranque genera una KEK AES de 256 bits. La contraseña protege la entrada de la KEK en PKCS#12. Un atributo propio de esa entrada guarda el catálogo en JSON codificado en Base64, con metadatos, claves públicas y privadas cifradas. Los metadatos son legibles para quien tenga el archivo.
- Cada clave privada PKCS#8 se cifra con AES-256-GCM, un IV aleatorio nuevo de 96 bits y una etiqueta de 128 bits. Los datos autenticados vinculan el cifrado al UUID, alias, algoritmo, tamaño y versión. Esta vinculación sustituye la referencia al propietario de Keycloak.
- Al rotar, la versión anterior queda revocada y se elimina su privada del catálogo. La pública permite verificar firmas anteriores. Destruir deshabilita también la verificación en la API. El borrado es lógico y las copias previas pueden conservar material.
- El archivo admite una instancia y se reemplaza de forma atómica. Docker lo guarda en el volumen `keys`. La API nativa usa `data/hsm.p12`. El diseño requiere un sistema de archivos local compatible con bloqueo y reemplazo atómico.

Es una demostración académica. La JVM maneja las claves en memoria y la contraseña da acceso a la KEK. Un HSM físico proporciona aislamiento adicional. En producción usaría identidad individual, autorización por operación, auditoría y transporte cifrado.

## English

A hardware security module (HSM) protects cryptographic keys and performs operations inside a dedicated device. This software implementation adapts the signing workflow from my Computer Engineering thesis (CUJAE, 2026). The client hashes the document locally. Only the digest reaches the API, and private keys stay inside the service.

The thesis used Spring Boot, PostgreSQL, Keycloak and a Streamlit client. This local edition uses a PKCS#12 file, one shared API key and Swagger UI to simplify evaluation. Per-user authentication, roles and the original audit system are outside its scope.

### Local setup

Set independent random values for `HSM_API_KEY` and `HSM_STORE_PASSWORD` using a shell example below, or copy `.env.example` to `.env` and populate it for Compose. Keep the password for subsequent starts. Run `docker compose up --build`. The image build runs the tests.

Open [Swagger UI](http://127.0.0.1:8080/swagger-ui/index.html), select **Authorize** and enter your API key. Documentation is accessible locally. All key operations require `X-API-Key`. For the terminal demo, use the same shell session with exported variables.

### Key management

- First startup generates a 256-bit AES key encryption key (KEK). The PKCS#12 password protects the KEK entry. A custom entry attribute stores a Base64-encoded JSON catalogue containing metadata, public keys and encrypted private keys. Anyone with file access can read metadata.
- Each PKCS#8 private key is wrapped with AES-256-GCM using a fresh random 96-bit IV and a 128-bit tag. Authenticated data binds the UUID, alias, algorithm, size and version to the ciphertext, replacing the original Keycloak owner binding.
- Rotation revokes the previous version and drops its private key from the catalogue. Its public key remains available for verification. Destruction also disables API verification. Deletion is logical and previous copies may retain key material.
- One instance holds the file lock and replaces the file atomically. Docker stores it in the `keys` volume. Native execution uses `data/hsm.p12`. Use a local filesystem supporting locks and atomic replacement.

This academic demonstration handles keys in JVM memory. The password unlocks the KEK. Hardware-backed isolation, individual identities, per-operation authorization, auditing and encrypted transport are production considerations.

## Architecture / Arquitectura

```mermaid
flowchart LR
    A["Client · SHA-2"] -->|Base64 digest| B["REST · X-API-Key"]
    B --> C["KeyService"]
    C --> D["SignatureService · RSA / ECDSA"]
    C --> E["KeyEncryptionService · AES-GCM"]
    D --> E
    C --> F[("PKCS#12 · KEK + catalogue")]
```

## Capturas / Screenshots

Firma de un hash SHA-256 calculado en el cliente / Signing a client-side SHA-256 digest:

![POST /sign](docs/images/swagger-sign.png)

Verificación de la firma / Signature verification:

![POST /verify](docs/images/swagger-verify.png)

## Pruebas / Tests

`mvn -B verify` ejecuta pruebas unitarias y de integración: GCM rechaza datos manipulados, las firmas se verifican con la API estándar de Java, el almacén sobrevive a reinicios, una contraseña incorrecta no lo abre y una segunda instancia queda bloqueada. CI las ejecuta en cada push. Las firmas también se han verificado de forma independiente con `openssl dgst -verify`.

`mvn -B verify` runs unit and integration tests: GCM rejects tampered data, signatures verify with the standard Java API, the store survives restarts, a wrong password cannot open it and a second instance is locked out. CI runs them on every push. Signatures were also checked independently with `openssl dgst -verify`.

## Demo

**Bash · Docker Compose · OpenSSL** — Primera ejecución / First run

```bash
export HSM_API_KEY="$(openssl rand -hex 32)"
export HSM_STORE_PASSWORD="$(openssl rand -hex 32)"
docker compose up --build -d
```

**PowerShell · Docker Compose** — Primera ejecución / First run

```powershell
function New-HsmSecret {
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    [Convert]::ToBase64String($bytes)
}
$env:HSM_API_KEY = New-HsmSecret
$env:HSM_STORE_PASSWORD = New-HsmSecret
docker compose up --build -d
```

**Java 17 + Maven** — Con variables exportadas / With exported variables

```bash
mvn verify
mvn spring-boot:run
```

**Bash · curl · jq · OpenSSL** — Con la API iniciada / Once the API is ready

```bash
api=http://127.0.0.1:8080/api/keys
hsm() {
  curl -fsS -H "X-API-Key: $HSM_API_KEY" -H 'Content-Type: application/json' "$@"
}
alias_name="demo-$(openssl rand -hex 5)"
id=$(hsm "$api" -d "{\"alias\":\"$alias_name\",\"algorithm\":\"EC\",\"keySize\":256}" | jq -er .id)
hash=$(printf '%s' 'Hola CUJAE' | openssl dgst -sha256 -binary | openssl base64 -A)
body=$(jq -nc --arg h "$hash" '{algorithm:"SHA256withECDSA",hash:$h}')
sig=$(hsm "$api/$id/sign" -d "$body" | jq -er .signature)
verify=$(jq -c --arg s "$sig" '. + {signature:$s}' <<< "$body")
hsm "$api/$id/verify" -d "$verify"   # {"valid":true}
hsm "$api/$id/public-key"
hsm "$api"
hsm "$api/$id"
hsm "$api/alias/$alias_name"
```

**Ciclo de vida opcional / Optional lifecycle** — Solo para la clave de demostración / Demo key only

```bash
hsm -X POST "$api/$id/rotate"
hsm "$api/$id/verify" -d "$verify"   # {"valid":true}
hsm -X DELETE "$api/$id"             # HTTP 204
```

## API

`/api/keys` · JSON · `X-API-Key` · [OpenAPI](http://127.0.0.1:8080/v3/api-docs)

| HTTP | Ruta / Path | Operación / Operation |
|---|---|---|
| POST | `/api/keys` | Crear / Create |
| GET | `/api/keys` | Listar versiones / List versions |
| GET | `/api/keys/{id}` | Metadatos / Metadata |
| GET | `/api/keys/alias/{alias}` | Versión activa / Active version |
| GET | `/api/keys/{id}/public-key` | Clave pública / PEM public key |
| POST | `/api/keys/{id}/sign` | Firmar hash / Sign digest |
| POST | `/api/keys/{id}/verify` | Verificar / Verify |
| POST | `/api/keys/{id}/rotate` | Rotar / Rotate |
| DELETE | `/api/keys/{id}` | Destruir versión / Destroy version |

| algorithm | keySize | Firma / Signature |
|---|---|---|
| `RSA` | 3072, 4096 | `SHA256withRSA`, `SHA384withRSA`, `SHA512withRSA` · PKCS#1 v1.5 |
| `EC` | 256 (P-256), 384 (P-384) | `SHA256withECDSA`, `SHA384withECDSA` · DER |

`hash` y `signature` se codifican en Base64 estándar. El hash debe tener 32, 48 o 64 bytes según el algoritmo. Un alias identifica una familia de versiones y queda reservado al destruirla.

`hash` and `signature` use standard Base64. Digest length must match the algorithm (32, 48 or 64 bytes). An alias identifies a version family and stays reserved after destruction.

| HTTP | Resultado / Result |
|---|---|
| 200 + `{"valid":false}` | Firma inválida / Invalid signature |
| 400 | Solicitud incorrecta / Invalid request |
| 401 | API key ausente o incorrecta / Missing or invalid API key |
| 404 | Clave inexistente / Unknown key |
| 409 | Alias ocupado o estado incompatible / Duplicate alias or incompatible state |

## Tesis / Thesis

Informe, presentación de defensa y diagramas del proyecto original / Thesis report, defense slides and diagrams: [Tesis-de-grado](https://github.com/AndyMartinezAparicio/Tesis-de-grado).

## Licencia / License

[MIT](LICENSE)
