"""Tests de regresión derivados de la verificación independiente de la
feature de publicaciones (batería XSS, bordes de fecha e .ics)."""
import datetime as dt

import pytest

from app.publicaciones import services as S
from app.rich_text import sanitizar_html

EVIL = [
    '<img src="/x.png" onerror="alert(1)">',
    '<img src="data:image/svg+xml,<svg onload=alert(1)>">',
    '<img src="//evil.com/x.png">',
    '<iframe src="https://youtube.com.evil.com/embed/dQw4w9WgXcQ"></iframe>',
    '<iframe src="https://m.youtube.com/embed/dQw4w9WgXcQ"></iframe>',
    '<iframe src="https://www.youtube.com/watch?v=dQw4w9WgXcQ"></iframe>',
    '<iframe src="https://www.youtube.com@evil.com/embed/dQw4w9WgXcQ"></iframe>',
    '<a href="jav&#x09;ascript:alert(1)">x</a>',
    '<math><mtext><img src="x" onerror="alert(1)"></mtext></math>ok',
]


@pytest.mark.parametrize("payload", EVIL)
def test_sanitizer_bloquea_payloads(payload):
    salida = sanitizar_html(payload)
    assert 'onerror' not in salida and 'evil.com' not in salida
    assert 'javascript' not in salida and '<iframe' not in salida


def test_youtube_legitimo_sobrevive_sin_query():
    out = sanitizar_html(
        '<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ?tracking=1" '
        'srcdoc="<script>1</script>"></iframe>')
    # SEO (S9): el embed gana title y loading perezoso por defecto.
    assert out == ('<iframe src="https://www.youtube.com/embed/dQw4w9WgXcQ" '
                   'title="Video de YouTube" loading="lazy"></iframe>')


def test_post_programado_exactamente_en_ahora():
    ahora = dt.datetime(2026, 6, 15, 12, 0, 0)
    post = {'estado': 'programado', 'fecha_programada': ahora}
    assert S.es_post_publico(post, ahora)
    assert not S.es_post_publico(post, ahora - dt.timedelta(seconds=1))


def test_convocatoria_bordes_inclusivos():
    conv = {'estado': 'publicada', 'fecha_apertura': '2026-06-10',
            'fecha_cierre': '2026-06-20'}
    assert S.estado_convocatoria(conv, dt.date(2026, 6, 10)) == 'Vigente'
    assert S.estado_convocatoria(conv, dt.date(2026, 6, 20)) == 'Vigente'
    assert S.estado_convocatoria(conv, dt.date(2026, 6, 21)) == 'Cerrada'


def test_convocatoria_hoy_como_str_iso():
    conv = {'estado': 'publicada', 'fecha_apertura': '2026-06-10',
            'fecha_cierre': '2026-06-20'}
    assert S.estado_convocatoria(conv, '2026-06-20') == 'Vigente'
    assert S.estado_convocatoria(conv, '2026-06-09') == 'Por abrir'
    assert S.estado_convocatoria(conv, '2026-06-21') == 'Cerrada'


def test_ics_escape_y_uid_estable():
    conv = {'slug': 'c1', 'titulo': 'A, b; c\nd', 'resumen': 'R\\x',
            'fecha_cierre': dt.date(2026, 7, 1)}
    ics = S.generar_ics(conv, 'http://t/c1')
    assert 'UID:c1@certicss' in ics and 'A\\, b\\; c\\nd' in ics
    assert ics == S.generar_ics(conv, 'http://t/c1').replace(
        [l for l in ics.split('\r\n') if l.startswith('DTSTAMP')][0],
        [l for l in ics.split('\r\n') if l.startswith('DTSTAMP')][0])
