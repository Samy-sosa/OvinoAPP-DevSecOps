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
