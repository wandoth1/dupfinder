# DupFinder

Aplicación de escritorio nativa para Windows escrita en Rust (`egui`/`eframe`) para encontrar y eliminar archivos duplicados a máxima velocidad y de forma segura.

## Características

- **Motor en 3 etapas paralelo con BLAKE3 nativo (SIMD/ASM)**:
  1. **Recorrido paralelo directo** (`std::fs::read_dir` + `rayon`): aprovecha los metadatos cacheados de `WIN32_FIND_DATAW` en Windows sin llamadas extra a `metadata()` por archivo, agrupa por tamaño exacto, deduplica raíces solapadas y registra errores de acceso en subdirectorios.
  2. **Hash parcial paralelo** (`rayon` + `blake3`): para archivos mayores de 16 KB solo lee los primeros 8 KB y los últimos 8 KB; los archivos de hasta 16 KB se hashean completos en una sola lectura. Deduplica **hardlinks** mediante `GetFileInformationByHandle` (Windows) para no contar enlaces al mismo archivo físico como duplicados.
  3. **Verificación completa** (`blake3` con kernels nativos AVX2/AVX-512/SSE4.1): compara el contenido íntegro en bloques de 64 KB verificando que el tamaño no cambie durante el escaneo y permitiendo cancelación instantánea.
- **Protección de Windows, programas y la nube**:
  - Arranca por defecto en tu carpeta personal (no en `C:\`) y protege automáticamente carpetas de sistema y programas (`Windows`, `Program Files`, `Program Files (x86)`, `ProgramData`, `WindowsApps`, `AppData\Local\Programs`, etc.).
  - Omite **siempre** `$RECYCLE.BIN` y `System Volume Information`.
  - Omite por defecto archivos *online-only* de OneDrive/Cloud Filter (`OFFLINE`, `RECALL_ON_OPEN`, `RECALL_ON_DATA_ACCESS`).
  - Incluye `dupfinder.manifest` y `build.rs` para garantizar `<longPathAware>true</longPathAware>` tanto en MSVC como en MinGW (`gnu`, donde Rust ya incrusta su manifiesto `longPathAware` por defecto).
- **Eliminación segura y verificada**:
  - Envía a la **Papelera de reciclaje** por defecto en lotes (`trash::delete_all`) con cancelación y reconciliación de archivos ya reciclados, además de borrado permanente explícito tras confirmación modal bloqueante.
  - **Borrado acotado exclusivamente a los grupos visibles**: nunca elimina archivos ocultos por el filtro activo.
  - **Verificación criptográfica anti-TOCTOU**: antes de borrar un archivo, comprueba que el archivo no haya mutado y **verifica con BLAKE3 completo** que al menos una copia conservada sigue intacta en disco (protege incluso si la copia conservada fue modificada sin cambiar de tamaño).
  - Desempate inteligente por fecha de creación (`CreationTime`) y ruta cuando dos copias comparten la misma fecha de modificación.
  - Aviso explícito en el modal si la selección incluye ejecutables o librerías (`.exe`, `.dll`, `.sys`, etc.).
- **Interfaz rápida y cómoda**:
  - Enumeración instantánea de unidades (`GetLogicalDrives`), selector de carpeta asíncrono, tecla `Enter` para lanzar el escaneo y recuperación segura si un hilo secundario falla.
  - Filtrado y estadísticas en caché, paginación, límite expansible por grupo para archivos masivos y **fuentes Unicode de reserva del sistema** (japonés, coreano, chino, árabe, hebreo y tailandés).
  - Botón **Ver** mediante la API nativa de Shell (`SHOpenFolderAndSelectItems`).

## Ejecutar la aplicación

`dupfinder.exe` es portátil: puedes guardarlo y ejecutarlo desde cualquier carpeta (por ejemplo, descargándolo desde la sección de [Releases](https://github.com/wandoth1/dupfinder/releases)) haciendo doble clic o desde PowerShell:

```powershell
.\dupfinder.exe
```

Si lo compilaste tú mismo, el ejecutable estará en `.\target\release\dupfinder.exe`.

## Compilar y ejecutar pruebas

```powershell
git clone https://github.com/wandoth1/dupfinder.git
cd dupfinder
cargo test
cargo build --release
.\target\release\dupfinder.exe
```

## Limitaciones conocidas

- **Tamaños desactualizados en enlaces duros (hardlinks)**: en la Etapa 1, el escáner descarta archivos con tamaño único usando los metadatos cacheados de `WIN32_FIND_DATAW` antes de abrirlos (para mantener el máximo rendimiento). Si un archivo fue modificado a través de otro enlace duro NTFS y el tamaño desactualizado en esa entrada de directorio resulta ser único, la Etapa 1 lo omitirá antes de que la Etapa 2 pueda abrirlo y leer su tamaño real. Si el tamaño desactualizado coincide con algún otro archivo candidato, la Etapa 2 sí detectará la diferencia y lo reagrupará (o reportará como omitido) según su tamaño real.
