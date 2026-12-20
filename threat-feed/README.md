# Contrato del feed v1

La publicación online requiere respuestas completas de CISA KEV, Packagist y OSV. KEV debe entregar un catálogo no vacío que coincida con su `count`. Packagist debe incluir una lista por paquete del catálogo público, aunque esté vacía. La [API de Packagist](https://packagist.org/apidoc#list-security-advisories) puede omitir nombres sin datos. El 19 de diciembre de 2026 se contrastó la lista del proyecto con el catálogo público de nombres por proveedor. Los diez nombres ausentes figuran en `PackagistAdvisoryConnector::UNLISTED_PACKAGES`. Se siguen consultando y procesando si hay respuesta. Sus omisiones se registran en `packages_without_data`. Cualquier otra omisión bloquea la publicación. Al modificar la lista de seguimiento, revisar estas excepciones contra el catálogo. OSV admite `{}` o una lista vacía en la primera página y debe completar todas las páginas anunciadas.

El recolector escribe un registro JSON por fuente en stderr con el prefijo `Source status`. Incluye `status`, `last_success_at` en UTC cuando la fuente completó esta ejecución, `packages_requested` para Packagist y OSV, `records` normalizados y `error`. Cero registros es un resultado válido de una consulta completa. Un fallo deja fecha y conteo en `null` y termina la recolección con código distinto de cero antes de escribir el candidato. El modo explícito `--offline` genera a partir de los datos curados.

El recolector valida y conserva en memoria la procedencia de la puntuación. El formato firmado 1.0.0 mantiene el campo numérico `cvss_score` y omite `cvss_source` para seguir siendo compatible con los validadores estrictos anteriores. El firmante rechaza el campo adicional. Los lectores admiten ambas formas y tratan la procedencia ausente como desconocida.

- `reported` indica una puntuación upstream o una puntuación calculada desde un vector CVSS upstream.
- `estimated` indica una aproximación a partir de una etiqueta de severidad.
- `curated` indica un valor del catálogo mantenido manualmente.
- `unknown` indica un valor de compatibilidad sin procedencia verificable. Los consumidores pueden aplicar este valor cuando un feed anterior omita el campo.

El merge conserva juntos el score y su procedencia y da prioridad a los registros curados. Un score upstream con procedencia `reported` desplaza a uno `estimated` aunque ambos tengan el mismo valor.

El workflow compara el candidato con el feed de la rama y exige una secuencia mayor tanto al recolectar como al firmar con `--previous`. La verificación de una publicación existente admite relecturas. Un build offline local puede reutilizar la secuencia si supera las demás comprobaciones de regresión.
