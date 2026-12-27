###
###
###  Este archivo contiene funciones relacionadas con la administración de usuarios
###  de CertiCSS.
###
###
from flask import Blueprint, request, render_template, redirect, url_for, flash, abort, jsonify
from flask_login import login_user, current_user, login_required
from bson.objectid import ObjectId
from bson.errors import InvalidId
from werkzeug.security import generate_password_hash
from datetime import datetime
from unicodedata import normalize
from PIL import Image
import os

from app.auth import UserRole, ALLOWED_USER_ROLES, ROLES_CREABLES, User, roles_required, role_required, hash_password
from app.helpers import validate_email

usuarios_bp = Blueprint('usuarios', __name__)

collection_usuarios = None
collection_participantes = None
collection_eventos = None
collection_unidades = None
app_config = None
log_event = None

def init_usuarios_module(usuarios_collection, participantes_collection, eventos_collection, unidades_collection, config, log_function):
    global collection_usuarios, collection_participantes, collection_eventos, collection_unidades, app_config, log_event
    collection_usuarios = usuarios_collection
    collection_participantes = participantes_collection
    collection_eventos = eventos_collection
    collection_unidades = unidades_collection
    app_config = config
    log_event = log_function


def allowed_file(filename):
    ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'pdf'}
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@usuarios_bp.route('/iniciar_sesion', methods=['GET', 'POST'])
def login():
    from flask import redirect, url_for
    return redirect(url_for('auth_routes.login'))


@usuarios_bp.route('/salir', methods=['POST'])
def salir():
    from flask import redirect, url_for
    return redirect(url_for('auth_routes.logout'))


###
### Página de registro
###
@usuarios_bp.route('/tablero/usuarios/registrar', methods=['GET', 'POST'])
@login_required
def registro():
    if request.method == 'POST':
        nombres = (request.form.get('nombres') or '').strip()
        apellidos = (request.form.get('apellidos') or '').strip()
        genero = request.form.get('genero')
        cedula = request.form.get('cedula')
        orcid = request.form.get('orcid')
        email = request.form.get('email')
        password = request.form.get('password')
        rol = request.form.get('rol')
        cargo = request.form.get('cargo')
        region = request.form.get('region')
        unidad_ejecutora = request.form.get('unidad_ejecutora')
        departamento = request.form.get('departamento')
        phone = request.form.get('phone')
        timestamp = datetime.now()

        # Validar campos obligatorios
        if not nombres or not apellidos:
            flash('Nombres y apellidos son obligatorios.', 'error')
            return redirect(url_for('usuarios.registro'))

        # Validar que el perfil actual pueda registrar usuarios y asignar ese rol
        roles_creables = ROLES_CREABLES.get(current_user.rol)
        if roles_creables is None:
            flash('No tienes permisos para registrar usuarios.', 'error')
            return redirect(url_for('usuarios.listar_usuarios'))

        if rol not in roles_creables:
            flash('Rol inválido o no permitido para tu perfil.', 'error')
            return redirect(url_for('usuarios.registro'))

        # Verificar si el usuario ya existe
        if collection_usuarios.find_one({"email": email}):
            flash('El usuario ya existe.')
            return redirect(url_for('usuarios.registro'))

        # Crear un nuevo usuario y guardar en la base de datos
        hashed_password = generate_password_hash(password)
        collection_usuarios.insert_one({
            'nombres': nombres,
            'apellidos': apellidos,
            'genero': genero,
            'cedula': cedula,
            'email': email,
            'orcid': orcid,
            'phone': phone,
            'password': hashed_password,
            'rol': rol,
            'cargo': cargo,
            'region': region,
            'unidad_ejecutora': unidad_ejecutora,
            'departamento': departamento,
            'jefe': False,
            'subjefe': False,
            'activo': True,
            'permisos': [],  # Inicializar sin permisos adicionales
            'timestamp': timestamp
        })
        log_event(f"Usuario [{current_user.email}] registró un nuevo usuario: {email}.")
        return redirect(url_for('usuarios.listar_usuarios'))

    return render_template('registrar_usuario.html')


###
### Ordenamiento de usuarios (tolerante a campos None o ausentes)
###
REGIONES_ORDEN = ['css01', 'css02', 'css03', 'css04', 'css06', 'css07', 'css09', 'css13', 'css082', 'css081', 'css088']


def _es_usuario_admin_unidad(usuario):
    """True si el usuario pertenece al bloque de unidades administrativas.

    El coordinador regional administrativo va dentro de su región territorial;
    solo cae en este bloque si quedó con region css00 (unidad administrativa).
    """
    rol = usuario.get('rol')
    if rol in ['coordinador-administrativo', 'simulacion']:
        return True
    return (rol == 'coordinador-regional-administrativo'
            and usuario.get('region') not in REGIONES_ORDEN)


def _texto_orden(valor):
    return valor if isinstance(valor, str) else ''


def _ordenar_usuarios(usuarios):
    """Ordena usuarios: DENADOI primero (jefe, subjefe, otros), luego por región,
    finalmente administrativos. Tolerante a campos None o ausentes."""
    usuarios_ordenados = []
    
    # 1. Primero usuarios DENADOI (jefe, subjefe, luego otros)
    denadoi_jefe = [u for u in usuarios if u.get('rol') == 'denadoi' and u.get('jefe', False)]
    denadoi_subjefe = [u for u in usuarios if u.get('rol') == 'denadoi' and u.get('subjefe', False)]
    denadoi_otros = [u for u in usuarios if u.get('rol') == 'denadoi' and not u.get('jefe', False) and not u.get('subjefe', False)]
    
    # Ordenar cada grupo por apellidos y nombres
    for grupo in [denadoi_jefe, denadoi_subjefe, denadoi_otros]:
        grupo.sort(key=lambda x: (_texto_orden(x.get('apellidos')), _texto_orden(x.get('nombres'))))
    
    usuarios_ordenados.extend(denadoi_jefe)
    usuarios_ordenados.extend(denadoi_subjefe)
    usuarios_ordenados.extend(denadoi_otros)
    
    # 2. Luego usuarios por provincia/región (excluyendo DENADOI, coordinador-administrativo y simulacion)
    regiones_orden = REGIONES_ORDEN
    
    ue_lookup = {}
    if collection_unidades is not None:
        for ue in collection_unidades.find({}, {"nombre": 1, "nivel_asistencial": 1, "nivel_complejidad": 1}):
            na = ue.get('nivel_asistencial', 0)
            nc = ue.get('nivel_complejidad', 0)
            if not isinstance(nc, (int, float)):
                nc = 0
            ue_lookup[ue['nombre']] = (na, nc)
    
    for region in regiones_orden:
        usuarios_region = [u for u in usuarios if u.get('region') == region and u.get('rol') not in ['denadoi', 'coordinador-administrativo', 'simulacion']]
        if usuarios_region:
            usuarios_region.sort(key=lambda x: (
                0 if x.get('rol') == 'coordinador-regional' else
                1 if x.get('rol') == 'coordinador-regional-administrativo' else 2,
                -ue_lookup.get(x.get('unidad_ejecutora') or '', (0, 0))[1],
                -ue_lookup.get(x.get('unidad_ejecutora') or '', (0, 0))[0],
                '' if x.get('rol') == 'coordinador-regional' else _texto_orden(x.get('unidad_ejecutora')),
                0 if x.get('rol') == 'coordinador-regional' else
                0 if x.get('rol') == 'coordinador-regional-administrativo' else
                0 if x.get('rol') == 'subdirector-docencia' else
                1 if x.get('rol') == 'coordinador-local' else
                2 if x.get('rol') == 'coordinador-departamental' else
                3 if x.get('rol') == 'secretario-docencia' else 9,
                _texto_orden(x.get('apellidos')),
                _texto_orden(x.get('nombres'))
            ))
            usuarios_ordenados.extend(usuarios_region)
    
    # 3. Finalmente usuarios administrativos (coordinador-administrativo y simulacion,
    #    más el regional administrativo que quedó con region css00)
    usuarios_admin = [u for u in usuarios if _es_usuario_admin_unidad(u)]
    usuarios_admin.sort(key=lambda x: (_texto_orden(x.get('apellidos')), _texto_orden(x.get('nombres'))))
    usuarios_ordenados.extend(usuarios_admin)
    
    return usuarios_ordenados


###
### Búsqueda de usuarios (tolerante a acentos y campos None)
###
def _normalizar(texto):
    """Minúsculas y sin acentos, para búsquedas insensibles."""
    if not isinstance(texto, str):
        return ''
    return normalize('NFKD', texto.lower()).encode('ascii', 'ignore').decode('ascii')


def _filtrar_usuarios(usuarios, q):
    """Filtra por nombres, apellidos, email, cédula o unidad ejecutora."""
    termino = _normalizar(q).strip()
    if not termino:
        return usuarios
    resultado = []
    for u in usuarios:
        campos = ' '.join([
            _normalizar(u.get('nombres')),
            _normalizar(u.get('apellidos')),
            _normalizar(u.get('email')),
            _normalizar(u.get('cedula')),
            _normalizar(u.get('unidad_ejecutora')),
        ])
        if termino in campos:
            resultado.append(u)
    return resultado


###
### Listado de usuarios
###
@usuarios_bp.route('/tablero/usuarios')
@usuarios_bp.route('/tablero/usuarios/page/<int:page>')
@login_required
def listar_usuarios(page=1):
    # Obtener todos los usuarios (sin paginación para poder ordenar correctamente)
    usuarios_cursor = collection_usuarios.find({"rol": {"$ne": "administrador"}})
    usuarios = list(usuarios_cursor)

    # Agregar foto_url a cada usuario
    for usuario in usuarios:
        usuario['foto_url'] = f"/static/usuarios/{usuario['foto']}" if usuario.get('foto') else "/static/assets/user-avatar.png"

    # Aplicar búsqueda si se proporciona
    q = (request.args.get('q') or '').strip()
    total_coleccion = len(usuarios)
    if q:
        usuarios = _filtrar_usuarios(usuarios, q)

    # Aplicar el ordenamiento
    usuarios_ordenados = _ordenar_usuarios(usuarios)
    
    # Aplicar paginación después del ordenamiento
    usuarios_por_pagina = 20
    total_usuarios = len(usuarios_ordenados)
    total_paginas = (total_usuarios + usuarios_por_pagina - 1) // usuarios_por_pagina
    
    inicio = (page - 1) * usuarios_por_pagina
    fin = inicio + usuarios_por_pagina
    usuarios_pagina = usuarios_ordenados[inicio:fin]

    # Determinar qué separadores mostrar en esta página
    separadores_mostrar = {
        'denadoi': False,
        'regiones': [],
        'administrativos': False
    }
    
    # Verificar si es la primera aparición de cada grupo en esta página
    if usuarios_pagina:
        # Verificar usuarios anteriores a esta página para saber qué separadores ya se mostraron
        usuarios_anteriores = usuarios_ordenados[:inicio] if inicio > 0 else []
        
        # Verificar qué grupos ya aparecieron antes de esta página
        grupos_anteriores = {
            'denadoi': any(u.get('rol') == 'denadoi' for u in usuarios_anteriores),
            'regiones': set(u.get('region') for u in usuarios_anteriores if u.get('rol') != 'denadoi' and not _es_usuario_admin_unidad(u)),
            'administrativos': any(_es_usuario_admin_unidad(u) for u in usuarios_anteriores)
        }
        
        # Determinar qué separadores mostrar en esta página
        for usuario in usuarios_pagina:
            if usuario.get('rol') == 'denadoi' and not grupos_anteriores['denadoi']:
                separadores_mostrar['denadoi'] = True
                grupos_anteriores['denadoi'] = True
            
            if (usuario.get('rol') != 'denadoi' and not _es_usuario_admin_unidad(usuario) and
                usuario.get('region') not in grupos_anteriores['regiones']):
                if usuario.get('region') not in separadores_mostrar['regiones']:
                    separadores_mostrar['regiones'].append(usuario.get('region'))
                grupos_anteriores['regiones'].add(usuario.get('region'))
            
            if (_es_usuario_admin_unidad(usuario) and
                not grupos_anteriores['administrativos']):
                separadores_mostrar['administrativos'] = True
                grupos_anteriores['administrativos'] = True

    return render_template('usuarios.html',
        usuarios=usuarios_pagina,
        usuarios_todos=usuarios_ordenados,  # Para el template
        separadores_mostrar=separadores_mostrar,
        page=page,
        total_paginas=total_paginas,
        total_usuarios=total_usuarios,
        total_coleccion=total_coleccion,
        q=q
    )


###
### Listado de usuarios regional
###
@usuarios_bp.route('/tablero/usuarios/mi-region')
@login_required
def listar_usuarios_region():
    # Solo coordinadores regionales pueden acceder
    if current_user.rol != 'coordinador-regional':
        abort(403)
    
    # Obtener usuarios de la misma región
    usuarios_cursor = collection_usuarios.find({
        "region": current_user.region,
        "rol": {"$ne": "administrador"}
    })
    usuarios = list(usuarios_cursor)

    # Agregar foto_url a cada usuario
    for usuario in usuarios:
        usuario['foto_url'] = f"/static/usuarios/{usuario['foto']}" if usuario.get('foto') else "/static/assets/user-avatar.png"

    # Función para ordenar usuarios según los criterios especificados
    def ordenar_usuarios(usuarios):
        ue_lookup = {}
        if collection_unidades is not None:
            for ue in collection_unidades.find({}, {"nombre": 1, "nivel_asistencial": 1, "nivel_complejidad": 1}):
                na = ue.get('nivel_asistencial', 0)
                nc = ue.get('nivel_complejidad', 0)
                if not isinstance(nc, (int, float)):
                    nc = 0
                ue_lookup[ue['nombre']] = (na, nc)
        
        usuarios.sort(key=lambda x: (
            0 if x.get('rol') == 'coordinador-regional' else
            1 if x.get('rol') == 'coordinador-regional-administrativo' else 2,
            -ue_lookup.get(x.get('unidad_ejecutora', ''), (0, 0))[1],
            -ue_lookup.get(x.get('unidad_ejecutora', ''), (0, 0))[0],
            x.get('unidad_ejecutora', '') if x.get('rol') != 'coordinador-regional' else '',
            0 if x.get('rol') == 'coordinador-regional' else
            0 if x.get('rol') == 'coordinador-regional-administrativo' else
            0 if x.get('rol') == 'subdirector-docencia' else
            1 if x.get('rol') == 'coordinador-local' else
            2 if x.get('rol') == 'coordinador-departamental' else
            3 if x.get('rol') == 'secretario-docencia' else 9,
            x.get('apellidos', ''),
            x.get('nombres', '')
        ))
        
        return usuarios

    # Aplicar el ordenamiento
    usuarios_ordenados = ordenar_usuarios(usuarios)

    return render_template('usuarios_region.html',
        usuarios=usuarios_ordenados,
        total_usuarios=len(usuarios_ordenados)
    )


###
### Edición de perfil de usuario
###
@usuarios_bp.route('/tablero/usuarios/<user_id>/editar', methods=['GET', 'POST'])
@login_required
def editar_usuario(user_id):
    # Solo el propio usuario o un administrador pueden editar un perfil.
    # Ningún rol territorial (incluido el regional administrativo) edita otros.
    if current_user.rol != 'administrador' and str(current_user.id) != str(user_id):
        abort(403)

    if request.method == 'POST':
        usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})
        if not usuario:
            return redirect(url_for('usuarios.listar_usuarios'))

        # Recoger los datos del formulario
        nombres = (request.form.get('nombres') or '').strip()
        apellidos = (request.form.get('apellidos') or '').strip()
        genero = request.form.get('genero')
        cedula = request.form.get('cedula')
        orcid = request.form.get('orcid')
        rol = request.form.get('rol')
        cargo = request.form.get('cargo')
        region = request.form.get('region')
        unidad_ejecutora = request.form.get('unidad_ejecutora')
        departamento = request.form.get('departamento')
        email = request.form.get('email')
        phone = request.form.get('phone')
        password = request.form.get('password')

        # Validar campos obligatorios
        if not nombres or not apellidos:
            flash('Nombres y apellidos son obligatorios.', 'error')
            return redirect(url_for('usuarios.editar_usuario', user_id=user_id))

        # Solo administradores pueden cambiar el rol y la jerarquia DENADOI
        if current_user.rol == 'administrador':
            jefe = request.form.get('jefe') == 'on' if 'jefe' in request.form else usuario.get('jefe', False)
            subjefe = request.form.get('subjefe') == 'on' if 'subjefe' in request.form else usuario.get('subjefe', False)
        else:
            rol = usuario.get('rol')
            jefe = usuario.get('jefe', False)
            subjefe = usuario.get('subjefe', False)

        # Validar rol permitido
        if rol not in ALLOWED_USER_ROLES and rol != UserRole.ADMINISTRADOR.value:
            flash('Rol inválido.', 'error')
            return redirect(url_for('usuarios.editar_usuario', user_id=user_id))

        # Crear un diccionario con los nuevos datos
        updated_user_data = {
            "nombres": nombres,
            "apellidos": apellidos,
            "genero": genero,
            "cedula": cedula,
            "orcid": orcid,
            "region": region,
            "phone": phone,
            "unidad_ejecutora": unidad_ejecutora,
            "departamento": departamento,
            "rol": rol,
            "cargo": cargo,
            "jefe": jefe,
            "subjefe": subjefe,
        }

        # Administradores pueden corregir el correo electrónico
        if current_user.rol == 'administrador' and email and email.strip().lower() != usuario.get('email', ''):
            valido, error = validate_email(email)
            if not valido:
                flash(error, 'error')
                return redirect(url_for('usuarios.editar_usuario', user_id=user_id))
            duplicado = collection_usuarios.find_one({"email": email.strip().lower(), "_id": {"$ne": ObjectId(user_id)}})
            if duplicado:
                flash('Ya existe otro usuario con ese correo electrónico.', 'error')
                return redirect(url_for('usuarios.editar_usuario', user_id=user_id))
            updated_user_data["email"] = email.strip().lower()

        # Procesar la foto de perfil
        foto_file = request.files.get('foto')
        if foto_file and allowed_file(foto_file.filename):
            foto_filename = f"{user_id}-foto.jpg"
            foto_path = os.path.join(app_config['USERS_FOLDER'], foto_filename)

            image = Image.open(foto_file)
            if image.mode != 'RGB':
                image = image.convert('RGB')

            # Redimensionar y recortar la imagen a 750x750 píxeles
            width, height = image.size

            # Calcular el tamaño del recorte
            if width > height:
                # La imagen es más ancha que alta
                left = (width - height) / 2
                top = 0
                right = (width + height) / 2
                bottom = height
            else:
                # La imagen es más alta que ancha
                left = 0
                top = (height - width) / 2
                right = width
                bottom = (height + width) / 2

            # Recortar la imagen
            image_cropped = image.crop((left, top, right, bottom))
            image_resized = image_cropped.resize((450, 450), Image.Resampling.LANCZOS)

            # Guardar la imagen
            image_resized.save(foto_path, 'JPEG')
            updated_user_data["foto"] = foto_filename

        # Solo actualizar la contraseña si se proporciona
        if password:
            updated_user_data["password"] = generate_password_hash(password)  # Asegúrate de importar y usar esta función

        # Actualizar el usuario en la base de datos
        collection_usuarios.update_one({"_id": ObjectId(user_id)}, {"$set": updated_user_data})

        email_original = usuario.get('email')
        email_nuevo = updated_user_data.get("email", email_original)

        if current_user.email == email_original:
            log_event(f"Usuario [{current_user.email}] actualizó su perfil.")
        else:
            detalle = f"perfil de {email_original}"
            if email_nuevo and email_nuevo != email_original:
                detalle += f" (correo corregido a {email_nuevo})"
            log_event(f"Usuario [{current_user.email}] actualizó {detalle}.")
        return redirect(url_for('usuarios.listar_usuarios'))  # Redirigir a la lista de usuarios

    # Obtener los datos del usuario
    usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})

    if usuario.get('foto'):
        foto_url = f"/static/usuarios/{usuario['foto']}"
    else:
        foto_url = None

    return render_template('editar_usuario.html', usuario=usuario, foto_url=foto_url)


###
### Eliminar foto de perfil
###
@usuarios_bp.route('/tablero/usuarios/<user_id>/eliminar_foto', methods=['POST'])
@login_required
def eliminar_foto(user_id):
    if current_user.rol != 'administrador' and str(current_user.id) != str(user_id):
        abort(403)
    print(f"Intentando eliminar la foto del usuario: {user_id}")  # Debug

    usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})

    if not usuario or not usuario.get("foto"):
        print("No se encontró una foto asociada en la base de datos.")  # Debug
        return redirect(url_for('usuarios.editar_usuario', user_id=user_id))

    # Ruta de la foto en el servidor
    foto_path = os.path.join(app_config['USERS_FOLDER'], f"{user_id}-foto.jpg")
    print(f"Ruta de la foto: {foto_path}")  # Debug
    print(f"Existe en el servidor: {os.path.exists(foto_path)}")  # Debug

    # Eliminar la foto
    try:
        if os.path.exists(foto_path):
            os.remove(foto_path)
            print("Foto eliminada correctamente.")  # Debug
        else:
            print("Foto no encontrada en el servidor.")  # Debug
    except Exception as e:
        print(f"Error al eliminar la foto: {str(e)}")  # Debug

    # Actualizar la base de datos
    collection_usuarios.update_one({"_id": ObjectId(user_id)}, {"$unset": {"foto": 1}})
    print("Registro de la foto eliminado de la base de datos.")  # Debug

    log_event(f"Usuario [{current_user.email}] eliminó la foto de perfil de {usuario.get('email')}.")

    return redirect(url_for('usuarios.editar_usuario', user_id=user_id))


###
### Perfil de usuario
###
@usuarios_bp.route('/tablero/usuarios/<user_id>')
@login_required
def mostrar_usuario(user_id):
    # Obtener los datos del usuario desde la base de datos usando el user_id
    try:
        usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})
    except InvalidId:
        usuario = None

    if not usuario:
        flash("Usuario no encontrado", "danger")
        return redirect(url_for('usuarios.listar_usuarios'))  # Redirigir a la lista de usuarios si no se encuentra

    foto_url = f"/static/usuarios/{usuario['foto']}" if usuario.get('foto') else None

    # Obtener eventos creados por el usuario (ordenados por fecha de inicio descendente)
    eventos = list(collection_eventos.find(
        {"autor": user_id}
    ).sort("fecha_inicio", -1))

    return render_template('perfil_usuario.html', usuario=usuario, foto_url=foto_url, eventos=eventos)


###
### Acciones de usuario
###
@usuarios_bp.route('/tablero/usuarios/<user_id>/eliminar', methods=['POST'])
@login_required
def eliminar_usuario(user_id):
    if current_user.rol != 'administrador':
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('usuarios.listar_usuarios'))

    # Obtener el usuario que se va a eliminar
    usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})

    if not usuario:
        flash('Usuario no encontrado.', 'error')
        return redirect(url_for('usuarios.listar_usuarios'))

    # Obtener el email del usuario que se va a eliminar
    email = usuario.get('email')

    # Eliminar el usuario de la base de datos
    collection_usuarios.delete_one({"_id": ObjectId(user_id)})

    log_event(f"Usuario [{current_user.email}] eliminó el usuario {email}.")
    flash('Usuario eliminado con éxito.')
    return redirect(url_for('usuarios.listar_usuarios'))


###
### Activar/desactivar usuario
###
@usuarios_bp.route('/tablero/usuarios/<user_id>/toggle_activo', methods=['POST'])
@login_required
def toggle_activo(user_id):
    # Get target user
    usuario = collection_usuarios.find_one({"_id": ObjectId(user_id)})
    if not usuario:
        flash('Usuario no encontrado.', 'error')
        return redirect(url_for('usuarios.listar_usuarios'))

    # Permission checks
    puede_modificar = False
    
    # 1. Administrators can modify anyone
    if current_user.rol == 'administrador':
        puede_modificar = True
    
    # 2. DENADOI users can modify anyone except jefe and subjefe DENADOI
    elif current_user.rol == 'denadoi':
        es_jefe_denadoi = usuario.get('rol') == 'denadoi' and usuario.get('jefe', False)
        es_subjefe_denadoi = usuario.get('rol') == 'denadoi' and usuario.get('subjefe', False)
        
        if es_jefe_denadoi or es_subjefe_denadoi:
            flash('No puedes modificar el estado del jefe o subjefe de DENADOI.', 'error')
            return redirect(url_for('usuarios.listar_usuarios'))
        
        puede_modificar = True
    
    # 3. Regional coordinators can modify users in their region (except themselves)
    elif current_user.rol == 'coordinador-regional':
        # Cannot modify themselves
        if str(current_user.id) == str(usuario.get('_id')):
            flash('No puedes modificar tu propio estado.', 'error')
            return redirect(url_for('usuarios.listar_usuarios'))
        
        # Can only modify users in the same region
        if current_user.region == usuario.get('region'):
            puede_modificar = True
        else:
            flash('Solo puedes modificar usuarios de tu región.', 'error')
            return redirect(url_for('usuarios.listar_usuarios'))
    
    if not puede_modificar:
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('usuarios.listar_usuarios'))

    email = usuario.get('email')

    # Cambiar el estado de "activo"
    nuevo_estado = not usuario.get('activo', False)
    collection_usuarios.update_one(
        {"_id": ObjectId(user_id)},
        {"$set": {"activo": nuevo_estado}}
    )

    log_event(f"Usuario [{current_user.email}] cambió el estado de {email} a {'activo' if nuevo_estado else 'inactivo'}.")
    return redirect(url_for('usuarios.listar_usuarios'))


###
### Base de datos de usuarios (edición directa, solo administrador)
### Parche temporal para corregir documentos corruptos (ej: campos null)
###
CAMPOS_PROTEGIDOS = {'_id', 'password', 'foto'}
CAMPOS_BOOLEANOS = {'jefe', 'subjefe', 'activo'}

@usuarios_bp.route('/tablero/bases-de-datos/usuarios')
@usuarios_bp.route('/tablero/bases-de-datos/usuarios/page/<int:page>')
@login_required
def db_usuarios(page=1):
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    usuarios_por_pagina = 50
    skip = (page - 1) * usuarios_por_pagina

    total_usuarios = collection_usuarios.count_documents({})
    usuarios_pagina = list(
        collection_usuarios.find({})
        .sort('email', 1)
        .skip(skip)
        .limit(usuarios_por_pagina)
    )

    for usuario in usuarios_pagina:
        usuario['id_str'] = str(usuario['_id'])
        usuario['foto_url'] = f"/static/usuarios/{usuario['foto']}" if usuario.get('foto') else "/static/assets/user-avatar.png"

    campos = set()
    for usuario in usuarios_pagina:
        campos.update(usuario.keys())

    campos_importantes = ['nombres', 'apellidos', 'email', 'cedula', 'phone', 'rol', 'region',
                          'unidad_ejecutora', 'departamento', 'cargo', 'genero', 'orcid',
                          'jefe', 'subjefe', 'activo']
    campos.update(campos_importantes)
    campos.discard('_id')
    campos.discard('id_str')

    campos = sorted(campos)

    total_paginas = (total_usuarios + usuarios_por_pagina - 1) // usuarios_por_pagina

    return render_template('bd_usuarios.html',
        usuarios=usuarios_pagina,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_usuarios=total_usuarios)


@usuarios_bp.route('/actualizar_campo_usuario', methods=['POST'])
@login_required
def actualizar_campo_usuario():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    data = request.get_json()
    user_id = data.get('user_id')
    campo = data.get('campo')
    valor = data.get('valor', '')

    if not all([user_id, campo]):
        return jsonify({'success': False, 'error': 'Faltan datos requeridos'})

    if campo in CAMPOS_PROTEGIDOS:
        return jsonify({'success': False, 'error': f'El campo {campo} no puede editarse aquí'})

    if campo in CAMPOS_BOOLEANOS:
        valor = str(valor).strip().lower() in ('true', '1', 'si', 'sí', 'yes')

    try:
        result = collection_usuarios.update_one(
            {'_id': ObjectId(user_id)},
            {'$set': {campo: valor}}
        )

        if result.modified_count > 0 or result.matched_count > 0:
            log_event(f"Usuario [{current_user.email}] editó directamente el campo '{campo}' del usuario {user_id} vía BD Usuarios.")
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'No se pudo actualizar el campo'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})