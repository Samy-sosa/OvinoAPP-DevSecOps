# OvinoAPP DevSecOps

Repositorio independiente de calificación estática de imágenes. El incremento I.2.3 califica el candidato PostgreSQL 18.7 Alpine 3.24 para pruebas sintéticas. El workflow manual y sus tres componentes auxiliares forman el paquete de calificación.

## Ejecución

Requiere aprobación humana del commit exacto, visibilidad pública confirmada, GitHub Actions habilitado y confirmación de presupuesto adicional de 0 USD, incluido el almacenamiento de artefactos. El runner estándar público `ubuntu-24.04` dispone de cómputo gratuito. El preflight comprueba la capacidad efectiva.

1. Tras la aprobación de publicación, publicar en la rama predeterminada el paquete revisado y este harness. Registrar su SHA completo.
2. En Actions, seleccionar **I.2.3 PostgreSQL qualification** y **Run workflow** en la rama predeterminada. Introducir el SHA aprobado en `approved_sha` y confirmar `budget_confirmed` únicamente tras comprobar presupuesto y almacenamiento. Comprobar que no hay ejecuciones activas ni pendientes y despachar una sola vez.
3. Esperar el resultado (un job, máximo 30 minutos, concurrencia una). Descargar el artefacto `postgres-i23-<run_id>` antes de que expire (un día, máximo 10 MiB de evidencia). Comprobar estado, materiales, integridad OCI, SBOM, resultado Trivy y hallazgos HIGH/CRITICAL del candidato. El gate exige cero HIGH y CRITICAL con DB vigente e inventario completo.
4. Registrar el SHA, run, digest e informe para revisión humana. Comparar los resultados bajo custodia del responsable cuando proceda. Una ejecución fallida o con evidencia incompleta mantiene la calificación pendiente. Cada intento nuevo requiere nueva aprobación y confirmación de presupuesto.

Los logs y artefactos de este repositorio se tratarán como públicos. Utiliza únicamente materiales públicos fijados y datos sintéticos. Las evidencias descargadas se custodian fuera del árbol publicable. La calificación se limita al digest candidato; la integración y el despliegue se someten a los controles propios del producto.

[Runner estándar](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) · [Facturación](https://docs.github.com/en/billing/concepts/product-billing/github-actions) · [Despacho manual](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow)

## I.2.4 · Custodia y banco operativo PostgreSQL

I.2.4 tiene dos workflows manuales, ambos en `ubuntu-24.04`, con concurrencia uno y 30 minutos máximos. Cada despacho exige el SHA completo aprobado, primer intento y confirmación de presupuesto adicional de 0 USD.

1. **I.2.4 PostgreSQL custody** reconstruye con los cuatro archivos I.2.3 fijados en R2. Exige el manifiesto OCI `sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1`, Trivy vigente y cero HIGH/CRITICAL. Con confirmación de paquete privado, copia a GHCR y recupera el mismo digest a otro layout para verificar todos los blobs. Un digest distinto se detiene antes de publicar y constituye candidato nuevo.
2. **I.2.4 PostgreSQL operations** requiere Run ID, SHA, Artifact ID y digest del artefacto de custodia exitoso. Verifica run y gate Trivy vigentes, descarga ese artefacto, y sólo consume `ghcr.io/samy-sosa/ovinoapp-devsecops-postgres@sha256:d8e2aab6dc9d5c460381449931d54acaf88224ad10093bd1b83d809e47c5f7e1`.

Las pruebas sintéticas cubren configuración e identidad OCI, cuentas de sistema, gosu, rechazo de acceso a un archivo root-only, entrypoint original, PostgreSQL 18.7, privilegios por base/rol, TLS con verify-full, rechazo de CA incorrecta y transporte sin TLS, Flyway 11.14.1, pgJDBC 42.7.14, persistencia por volumen y dump/restore. El script remoto elimina contenedor, red, volumen y certificados al terminar. No ejecuta código del backend ni Keycloak.

Antes de cualquier despacho, comprobar que GHCR no cobra adicionalmente, que el hard stop de 0 USD sigue activo y que la capacidad del plan basta. El paquete nuevo de Container registry es privado por defecto y el primer push desde este repositorio lo vincula automáticamente. El workflow exige lectura del inventario de paquetes antes de escribir, confirma `visibility=private` después de crear, y falla cerrado si el token no puede probarlo. La credencial local observada devolvió 403 porque sus scopes `gist, repo, workflow` no contienen `read:packages`; los workflows no reutilizan esa credencial y limitan `GITHUB_TOKEN` al job de escritura o lectura que corresponde.

Los logs del repositorio público y los artefactos de 10 MiB por un día se consideran públicos. Sólo se adjuntan resultados sintéticos, digests, inventario de paquetes públicos y CVE genéricos de dependencias; no se incluyen contraseñas, claves privadas, rutas personales, hallazgos históricos internos ni datos del backend. Una revisión de Gitleaks del contenido exacto sigue siendo requisito antes del commit.

La escritura del paquete GHCR y el despacho de ambos workflows requieren confirmación humana específica después de verificar permisos, visibilidad privada y coste. Esta implementación no publica imágenes ni inicia workflows.