#!/usr/bin/env python3
# -*- coding: utf-8 -*-
###
###
###  Migración de coordinadores regionales administrativos
###
###  Contexto: el rol único `coordinador-regional` mezclaba al titular
###  oficial de docencia regional con personas de otra unidad administrativa
###  con cobertura regional. Existe el rol nuevo
###  `coordinador-regional-administrativo`, sin permisos de docencia.
###
###  Modos:
###    --report                  Clasifica a cada `coordinador-regional`
###                              activo según el tipo de su unidad ejecutora
###                              y muestra la lista para revisión humana.
###                              No escribe nada.
###    --apply --cedulas a,b,c   Cambia el rol SOLO de las cédulas indicadas
###                              (deben ser coordinadores regionales).
###    --dry-run                 Con --apply: imprime lo que haría sin escribir.
###
###  Clasificación (heurística de revisión, NO regla permanente):
###    titular                  unidad tipo 'Coordinación Regional'
###    candidato-administrativo cualquier otro tipo de unidad
###    revisar                  sin unidad o unidad no encontrada
###
###  Uso:
###    python scripts/migracion_coordinadores_regionales.py --report
###    python scripts/migracion_coordinadores_regionales.py --apply --cedulas 8-123-456,PE-21-789 --dry-run
###    python scripts/migracion_coordinadores_regionales.py --apply --cedulas 8-123-456,PE-21-789
###
###
import argparse
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from pymongo import MongoClient
from config import config

DB_NAME = 'certi_css'
ROL_TITULAR = 'coordinador-regional'
ROL_ADMINISTRATIVO = 'coordinador-regional-administrativo'
TIPO_COORDINACION_REGIONAL = 'Coordinación Regional'


def clasificar(tipo_unidad):
    """Clasifica a un coordinador regional según el tipo de su unidad."""
    if not tipo_unidad:
        return 'revisar'
    if tipo_unidad == TIPO_COORDINACION_REGIONAL:
        return 'titular'
    return 'candidato-administrativo'


def _tipos_por_unidad(col_unidades):
    """Mapa nombre (canónico y anteriores) -> tipo de unidad."""
    tipos = {}
    for unidad in col_unidades.find({}, {'nombre': 1, 'tipo': 1, 'nombres_anteriores': 1}):
        tipo = unidad.get('tipo', '')
        tipos[unidad.get('nombre', '')] = tipo
        for anterior in unidad.get('nombres_anteriores') or []:
            tipos[anterior] = tipo
    return tipos


def modo_report(col_usuarios, col_unidades):
    tipos = _tipos_por_unidad(col_unidades)
    regionales = list(col_usuarios.find(
        {'rol': ROL_TITULAR},
        {'nombres': 1, 'apellidos': 1, 'cedula': 1, 'region': 1,
         'unidad_ejecutora': 1, 'activo': 1},
    ).sort([('region', 1), ('apellidos', 1), ('nombres', 1)]))

    conteo = {'titular': 0, 'candidato-administrativo': 0, 'revisar': 0}
    print(f"{'CLASIFICACIÓN':24} {'CÉDULA':14} {'REGIÓN':8} {'ACTIVO':6} "
          f"{'NOMBRE':35} UNIDAD (tipo)")
    print('-' * 120)
    for usuario in regionales:
        unidad = usuario.get('unidad_ejecutora') or ''
        tipo = tipos.get(unidad)
        clase = clasificar(tipo if unidad else None)
        conteo[clase] += 1
        nombre = f"{usuario.get('nombres', '')} {usuario.get('apellidos', '')}".strip()
        print(f"{clase:24} {usuario.get('cedula', ''):14} "
              f"{usuario.get('region', ''):8} {str(usuario.get('activo', '')):6} "
              f"{nombre:35} {unidad} ({tipo or 'no encontrada'})")

    print('-' * 120)
    print(f"Total coordinadores regionales: {len(regionales)} | "
          f"titulares: {conteo['titular']} | "
          f"candidatos administrativos: {conteo['candidato-administrativo']} | "
          f"revisar: {conteo['revisar']}")
    print("\nRevise la lista con el usuario responsable antes de aplicar. "
          "La aplicación es solo por cédulas confirmadas (--cedulas).")


def modo_apply(col_usuarios, cedulas, dry_run):
    cedulas = [c.strip() for c in cedulas if c.strip()]
    if not cedulas:
        print('Error: --apply requiere --cedulas con al menos una cédula.', file=sys.stderr)
        sys.exit(1)

    aplicados = 0
    for cedula in cedulas:
        usuario = col_usuarios.find_one(
            {'cedula': cedula}, {'rol': 1, 'nombres': 1, 'apellidos': 1})
        if not usuario:
            print(f"  OMITIDA {cedula}: cédula no encontrada")
            continue
        if usuario.get('rol') != ROL_TITULAR:
            print(f"  OMITIDA {cedula}: rol actual '{usuario.get('rol')}' "
                  f"(no es {ROL_TITULAR})")
            continue
        nombre = f"{usuario.get('nombres', '')} {usuario.get('apellidos', '')}".strip()
        if dry_run:
            print(f"  [dry-run] {cedula} {nombre}: {ROL_TITULAR} -> {ROL_ADMINISTRATIVO}")
        else:
            col_usuarios.update_one(
                {'cedula': cedula, 'rol': ROL_TITULAR},
                {'$set': {'rol': ROL_ADMINISTRATIVO}},
            )
            print(f"  APLICADA {cedula} {nombre}: {ROL_TITULAR} -> {ROL_ADMINISTRATIVO}")
        aplicados += 1
    print(f"Total {'a aplicar (dry-run)' if dry_run else 'aplicados'}: {aplicados} de {len(cedulas)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', action='store_true',
                        help='Clasifica a los coordinadores regionales y muestra la lista. No escribe.')
    parser.add_argument('--apply', action='store_true',
                        help='Cambia el rol de las cédulas confirmadas.')
    parser.add_argument('--cedulas', default='',
                        help='Cédulas separadas por coma (requerido con --apply).')
    parser.add_argument('--dry-run', action='store_true',
                        help='Con --apply: solo imprime lo que haría.')
    args = parser.parse_args()

    if not any([args.report, args.apply]):
        parser.print_help()
        sys.exit(1)

    client = MongoClient(os.getenv('MONGO_URI', config.MONGO_URI))
    col_usuarios = client[DB_NAME]['usuarios']
    col_unidades = client[DB_NAME]['unidades']

    if args.report:
        modo_report(col_usuarios, col_unidades)
    if args.apply:
        modo_apply(col_usuarios, args.cedulas.split(','), args.dry_run)

    client.close()


if __name__ == '__main__':
    main()
