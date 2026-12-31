"""Sistema de publicación: posts y páginas administrables desde el tablero.

Blueprint sin url_prefix (rutas completas, como votacion). Cada unidad
posterior agrega aquí la importación de su módulo de rutas.
"""

from flask import Blueprint

publicaciones_bp = Blueprint('publicaciones', __name__)

# Rutas de administración de páginas (T2). Unidades posteriores agregan las suyas.
from app.publicaciones import admin  # noqa: E402,F401
from app.publicaciones import admin_posts  # noqa: E402,F401
from app.publicaciones import multimedia  # noqa: E402,F401
from app.publicaciones import admin_convocatorias  # noqa: E402,F401
from app.publicaciones import tarjetas_unidades  # noqa: E402,F401
from app.publicaciones import publico  # noqa: E402,F401

__all__ = ['publicaciones_bp']
