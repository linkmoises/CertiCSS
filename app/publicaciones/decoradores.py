"""Control de acceso del sistema de publicación (S2).

Decorador centralizado y reutilizable: 401 para visitantes anónimos y 403
para usuarios autenticados sin rol permitido (denadoi / administrador).
"""

from functools import wraps

from flask import abort
from flask_login import current_user


ROLES_PUBLICACIONES = ('administrador', 'denadoi')


def usuario_puede_editar_publicaciones(usuario=None):
    """True si el usuario (por defecto current_user) puede administrar
    el contenido de publicaciones (roles denadoi / administrador)."""
    usuario = current_user if usuario is None else usuario
    if not getattr(usuario, 'is_authenticated', False):
        return False
    rol = getattr(usuario, 'rol', None) or getattr(usuario, 'role', None)
    return rol in ROLES_PUBLICACIONES


def publicaciones_required(func):
    @wraps(func)
    def vista_protegida(*args, **kwargs):
        if not current_user.is_authenticated:
            abort(401)
        rol = getattr(current_user, 'rol', None) or getattr(current_user, 'role', None)
        if rol not in ROLES_PUBLICACIONES:
            abort(403)
        return func(*args, **kwargs)
    return vista_protegida
