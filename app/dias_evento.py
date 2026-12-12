###
###
### Días programados de actividad de un evento.
###
### El rango calendario (fecha_inicio–fecha_fin) no coincide necesariamente
### con los días en que hubo actividad: un evento de tres semanas sin
### actividad el fin de semana tiene 15 días programados, no 21. Esta es la
### fuente única para saber cuántos días se esperaban, en cuáles asistió el
### participante y si su asistencia fue completa; la consumen el cálculo de
### horas, el certificado y la constancia de asistencia.
###
### El organizador puede fijar los días exactos en el campo
### `dias_programados` del evento (incluir un sábado laborable, excluir un
### feriado entre semana). Los eventos legados sin ese campo usan los días
### hábiles del rango; si el rango no contiene ninguno (evento de solo fin
### de semana), se usan todos los días del rango.
###
###
import re
from datetime import date, datetime, timedelta

_FORMATOS_FECHA = (
    '%Y-%m-%d %H:%M:%S',
    '%Y-%m-%dT%H:%M:%S',
    '%Y-%m-%dT%H:%M',
    '%Y-%m-%d',
    '%Y%m%d',
)


def _a_fecha(valor):
    """Convierte datetime/date/texto de fecha a `date`; None si no es válida."""
    # datetime es subclase de date: hay que revisarlo primero.
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str):
        texto = valor.strip()
        if not texto:
            return None
        for formato in _FORMATOS_FECHA:
            try:
                return datetime.strptime(texto[:19], formato).date()
            except ValueError:
                continue
    return None


def _rango_del_evento(evento, inicio, fin):
    if inicio is None and isinstance(evento, dict):
        inicio = evento.get('fecha_inicio')
    if fin is None and isinstance(evento, dict):
        fin = evento.get('fecha_fin')

    fecha_inicio = _a_fecha(inicio)
    fecha_fin = _a_fecha(fin) or fecha_inicio
    if fecha_inicio and fecha_fin and fecha_fin < fecha_inicio:
        fecha_fin = fecha_inicio
    return fecha_inicio, fecha_fin


def dias_programados_por_defecto(inicio, fin):
    """Días hábiles entre inicio y fin; si no hay ninguno, todo el rango."""
    fecha_inicio, fecha_fin = _rango_del_evento({}, inicio, fin)
    if not fecha_inicio:
        return []

    dias = []
    actual = fecha_inicio
    while actual <= fecha_fin:
        dias.append(actual)
        actual += timedelta(days=1)

    habiles = [d for d in dias if d.weekday() < 5]
    return habiles or dias


def _fechas_explicitas(evento):
    """Fechas válidas del campo `dias_programados`, sin acotar al rango."""
    if not isinstance(evento, dict):
        return []
    valor = evento.get('dias_programados')
    if valor is None:
        return []
    if isinstance(valor, str):
        valor = re.split(r'[,;\s]+', valor.strip())
    try:
        return [fecha for fecha in (_a_fecha(item) for item in valor) if fecha]
    except TypeError:
        return []


def obtener_dias_programados(evento, inicio=None, fin=None):
    """Días de actividad esperados del evento, ordenados y sin duplicados.

    Manda la lista explícita del organizador acotada al rango; si no hay
    ninguna fecha explícita válida dentro del rango, se deriva el defecto
    (lunes a viernes, o todo el rango si no contiene días hábiles).
    """
    fecha_inicio, fecha_fin = _rango_del_evento(evento, inicio, fin)

    explicitos = sorted(set(_fechas_explicitas(evento)))
    if explicitos and fecha_inicio and fecha_fin:
        dentro = [d for d in explicitos if fecha_inicio <= d <= fecha_fin]
        if dentro:
            return dentro
    elif explicitos:
        return explicitos

    return dias_programados_por_defecto(fecha_inicio, fecha_fin)


def dias_asistidos_programados(fechas_asistidas, programados):
    """Fechas distintas en que el participante asistió a un día programado.

    Un registro en un día no programado (fin de semana sin actividad,
    feriado) no cuenta como día asistido esperado; los duplicados cuentan
    una sola vez.
    """
    esperados = {fecha for fecha in (_a_fecha(d) for d in programados or []) if fecha}
    asistidos = {fecha for fecha in (_a_fecha(d) for d in fechas_asistidas or []) if fecha}
    return sorted(esperados & asistidos)


def dias_efectivos_asistencia(fechas_asistidas, programados):
    """Días que cuentan como asistencia a efectos de horas y texto.

    Normalmente son los programados asistidos. Si hay registros pero
    ninguno cae en un día programado (p. ej. asistencia un sábado que el
    organizador no programó), cuentan los días asistidos reales: no es lo
    mismo que no tener registros, y no debe derivar en carga total.
    """
    intersectados = dias_asistidos_programados(fechas_asistidas, programados)
    if intersectados:
        return intersectados
    return sorted({fecha for fecha in (_a_fecha(d) for d in fechas_asistidas or []) if fecha})


def asistencia_completa(programados, asistidas):
    """True si el participante asistió a todos los días programados."""
    esperados = {fecha for fecha in (_a_fecha(d) for d in programados or []) if fecha}
    presentes = {fecha for fecha in (_a_fecha(d) for d in asistidas or []) if fecha}
    return bool(esperados) and esperados <= presentes


def validar_dias_programados(valor, inicio, fin):
    """Valida el texto de días programados proveniente de un formulario.

    Devuelve (fechas canónicas 'AAAA-MM-DD' ordenadas sin duplicados,
    errores). Un texto vacío no es error: el llamador aplica el defecto.
    """
    fecha_inicio, fecha_fin = _rango_del_evento({}, inicio, fin)

    if valor is None:
        return [], []
    if isinstance(valor, str):
        tokens = [t for t in re.split(r'[,;\s]+', valor.strip()) if t]
    else:
        try:
            tokens = list(valor)
        except TypeError:
            return [], [f'Valor no válido: {valor}']

    canonicos = set()
    errores = []
    for token in tokens:
        fecha = _a_fecha(token)
        if not fecha:
            errores.append(f'Fecha no válida: {token}')
        elif fecha_inicio and fecha_fin and not (fecha_inicio <= fecha <= fecha_fin):
            errores.append(f'Fecha fuera del rango del evento: {token}')
        else:
            canonicos.add(fecha.isoformat())
    return sorted(canonicos), errores


def formatear_rango_programado(dias):
    """Rango entre el primer y último día programado, formato de certificados.

    Ej.: '05 de agosto de 2026', '05 al 09 de agosto de 2026',
    '31 de agosto al 02 de septiembre de 2026'.
    """
    fechas = sorted({fecha for fecha in (_a_fecha(d) for d in dias or []) if fecha})
    if not fechas:
        return ''

    primero, ultimo = fechas[0], fechas[-1]
    if primero == ultimo:
        return primero.strftime('%d de %B de %Y')
    if primero.year == ultimo.year and primero.month == ultimo.month:
        return f"{primero.strftime('%d')} al {ultimo.strftime('%d')} de {ultimo.strftime('%B de %Y')}"
    if primero.year == ultimo.year:
        return f"{primero.strftime('%d de %B')} al {ultimo.strftime('%d de %B de %Y')}"
    return f"{primero.strftime('%d de %B de %Y')} al {ultimo.strftime('%d de %B de %Y')}"
