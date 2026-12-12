"""
Backfill: agrega el campo `dias_programados` a los eventos que no lo tienen.

Sin el campo, certificados y constancias derivan el defecto (lunes a
viernes del rango, o todo el rango si no hay días hábiles). Este script
persiste ese valor ya calculado para que el dato quede explícito.

Seguridad:
- Por defecto es dry-run: solo imprime lo que haría.
- No toca eventos padre (sus fechas reales viven en los eventos hijos).
- Si hay registros de asistencia en días fuera de la propuesta (p. ej. un
  sábado laborable), el evento se reporta y NO se actualiza salvo con
  --force, porque la propuesta no lo representa bien.

Uso:
    python scripts/backfill_dias_programados.py [--codigo COD] [--apply] [--force]
"""

import argparse
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import collection_eventos, collection_participantes
from app.dias_evento import obtener_dias_programados, _a_fecha


def fechas_reales_asistidas(codigo_evento, inicio, fin):
    """Días distintos con algún registro de participante dentro del rango."""
    indices = collection_participantes.distinct(
        "indice_registro", {
            "codigo_evento": codigo_evento,
            "rol": "participante",
            "indice_registro": {
                "$gte": inicio.strftime('%Y%m%d'),
                "$lte": fin.strftime('%Y%m%d'),
            },
        })
    fechas = set()
    for indice in indices:
        try:
            fechas.add(datetime.strptime(str(indice), '%Y%m%d').date())
        except (ValueError, TypeError):
            continue
    return fechas


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--codigo', help='Limitar a un solo evento')
    parser.add_argument('--apply', action='store_true',
                        help='Escribir los cambios (sin esto es dry-run)')
    parser.add_argument('--force', action='store_true',
                        help='Aplicar también eventos con asistencia fuera de la propuesta')
    args = parser.parse_args()

    filtro = {"$or": [{"dias_programados": {"$exists": False}},
                      {"dias_programados": []}]}
    if args.codigo:
        filtro = {"$and": [filtro, {"codigo": args.codigo}]}

    actualizados = omitidos = 0
    for evento in collection_eventos.find(filtro):
        codigo = evento.get('codigo')
        if evento.get('evento_padre'):
            print(f"OMITIDO  {codigo}: evento padre (los días viven en los hijos)")
            omitidos += 1
            continue

        propuestos = obtener_dias_programados(evento)
        if not propuestos:
            print(f"OMITIDO  {codigo}: sin fechas de evento utilizables")
            omitidos += 1
            continue

        # La ventana real debe cubrir el rango calendario completo, no solo
        # los días propuestos: incluye extremos de fin de semana.
        inicio_cal = _a_fecha(evento.get('fecha_inicio')) or propuestos[0]
        fin_cal = _a_fecha(evento.get('fecha_fin')) or propuestos[-1]
        reales = fechas_reales_asistidas(codigo, inicio_cal, fin_cal)
        fuera = sorted(reales - set(propuestos))
        aviso = ''
        if fuera:
            aviso = ("  OJO: asistencia registrada fuera de la propuesta: "
                     + ", ".join(d.isoformat() for d in fuera))

        accion = 'APLICAR' if args.apply and (args.force or not fuera) else ('OMITIR' if fuera and not args.force else 'dry-run')
        print(f"{accion:8s} {codigo}: {len(propuestos)} días propuestos, "
              f"{len(reales)} días con asistencia{aviso}")
        if accion == 'OMITIR':
            omitidos += 1
            continue

        if args.apply and accion == 'APLICAR':
            collection_eventos.update_one(
                {"codigo": codigo},
                {"$set": {"dias_programados": [d.isoformat() for d in propuestos]}})
            actualizados += 1

    print(f"\nActualizados: {actualizados} · Omitidos: {omitidos} · "
          f"Modo: {'aplicación' if args.apply else 'dry-run (nada escrito)'}")


if __name__ == '__main__':
    main()
