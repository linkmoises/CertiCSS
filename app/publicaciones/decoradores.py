"""Control de acceso del sistema de publicación (S2).

Decorador centralizado y reutilizable: 401 para visitantes anónimos y 403
para usuarios autenticados sin rol permitido (denadoi / administrador).
"""

from functools import wraps

from flask import abort
from flask_login import current_user


ROLES_PUBLICACIONES = ('administrador', 'denadoi')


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
