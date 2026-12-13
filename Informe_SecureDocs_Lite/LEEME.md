# Informe SecureDocs Lite

main.tex contiene la portada y el formato institucional. informe.tex contiene el texto, los diagramas, la matriz de requisitos y las evidencias. En Overleaf, sube el ZIP y selecciona main.tex con pdfLaTeX.

Para compilar de forma local, ejecuta pdflatex main.tex dos veces desde esta carpeta.

Las capturas PNG se tomaron en el navegador con cuentas ficticias. El QR de enrolamiento se ocultó. figures/resultados-nest.txt reúne la salida de las pruebas documentadas. figures/p04-evidencia.txt documenta el cifrado y la recuperación. Abre figures/tls-local.pcapng en Wireshark y aplica tls y http como filtros de visualización. Si Wireshark requiere identificar el protocolo, usa Decode As… → TLS en el puerto TCP 18443.

Los diagramas de arquitectura y datos proceden de los bloques Mermaid de INFORME.md. La carpeta figures incluye las fuentes .mmd y los PDF vectoriales que utiliza el informe.
