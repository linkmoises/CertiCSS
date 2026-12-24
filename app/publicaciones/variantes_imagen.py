"""Variantes optimizadas (WebP) de las imágenes de publicaciones.

Las imágenes originales se conservan intactas como enlace de tamaño
completo; la variante se usa para mostrar en el contenido y en la
biblioteca del editor. Se guardan en una subcarpeta `variantes/` junto a
las originales, con el nombre original más el sufijo `.webp`.
"""

import os

LADO_MAXIMO = 1600
CALIDAD_WEBP = 80
CARPETA_VARIANTES = 'variantes'
SUFIJO = '.webp'


def ruta_variante(ruta_original):
    """Ruta de la variante WebP correspondiente a una imagen original."""
    return os.path.join(
        os.path.dirname(ruta_original), CARPETA_VARIANTES,
        os.path.basename(ruta_original) + SUFIJO)


def generar_variante(ruta_original, ruta_destino=None):
    """Crea o actualiza la variante optimizada y devuelve su ruta.

    Corrige la orientación EXIF, reduce el lado mayor a LADO_MAXIMO
    conservando la proporción y guarda en WebP sin metadatos.
    """
    from PIL import Image, ImageOps

    if ruta_destino is None:
        ruta_destino = ruta_variante(ruta_original)
    os.makedirs(os.path.dirname(ruta_destino), exist_ok=True)
    temporal = ruta_destino + '.tmp'
    try:
        with Image.open(ruta_original) as imagen:
            imagen = ImageOps.exif_transpose(imagen)
            if (imagen.mode in ('RGBA', 'LA')
                    or (imagen.mode == 'P' and 'transparency' in imagen.info)):
                imagen = imagen.convert('RGBA')
            else:
                imagen = imagen.convert('RGB')
            imagen.thumbnail((LADO_MAXIMO, LADO_MAXIMO), Image.Resampling.LANCZOS)
            imagen.save(temporal, 'WEBP', quality=CALIDAD_WEBP, method=4)
        os.replace(temporal, ruta_destino)
    except Exception:
        if os.path.isfile(temporal):
            try:
                os.remove(temporal)
            except OSError:
                pass
        raise
    return ruta_destino
