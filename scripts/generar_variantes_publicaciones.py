#!/usr/bin/env python3
"""Genera variantes WebP optimizadas para imágenes ya subidas a publicaciones.

Las variantes se guardan en `static/uploads/imagenes/variantes/` y se usan
para mostrar el contenido; las imágenes originales no se modifican.

Uso:
    python scripts/generar_variantes_publicaciones.py [--carpeta RUTA] [--forzar] [--dry-run]
"""

import argparse
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from app.publicaciones.variantes_imagen import (  # noqa: E402
    CARPETA_VARIANTES,
    generar_variante,
    ruta_variante,
)

EXTENSIONES = {'.jpg', '.jpeg', '.png'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--carpeta',
        default=os.path.join(RAIZ, 'static', 'uploads', 'imagenes'),
        help='Carpeta de imágenes originales (por defecto static/uploads/imagenes)')
    parser.add_argument('--forzar', action='store_true',
                        help='Regenerar variantes existentes')
    parser.add_argument('--dry-run', action='store_true',
                        help='Solo mostrar lo que haría')
    args = parser.parse_args()

    carpeta = os.path.abspath(args.carpeta)
    if not os.path.isdir(carpeta):
        print(f'No existe la carpeta: {carpeta}', file=sys.stderr)
        return 1

    generadas = omitidas = errores = 0
    for nombre in sorted(os.listdir(carpeta)):
        if nombre == CARPETA_VARIANTES:
            continue
        ruta = os.path.join(carpeta, nombre)
        if not os.path.isfile(ruta):
            continue
        if os.path.splitext(nombre)[1].lower() not in EXTENSIONES:
            continue
        variante = ruta_variante(ruta)
        if os.path.isfile(variante) and not args.forzar:
            omitidas += 1
            continue
        if args.dry_run:
            print(f'GENERARÍA {nombre}')
            generadas += 1
            continue
        try:
            generar_variante(ruta, variante)
            print(f'GENERADA  {nombre}')
            generadas += 1
        except Exception as error:
            print(f'ERROR     {nombre}: {error}', file=sys.stderr)
            errores += 1
    print(f'Resumen: {generadas} generadas, {omitidas} omitidas, {errores} errores')
    return 1 if errores else 0


if __name__ == '__main__':
    raise SystemExit(main())
