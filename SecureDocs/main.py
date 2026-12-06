from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional

from database import Usuario, Documento, Auditoria, Rol, Departamento
from seed import poblar_bd
from security.auth import get_db, crear_token, obtener_usuario_actual
from security.rbac_service import verificar_rbac
from security.abac_engine import evaluar_abac
from security.audit_service import registrar_auditoria

app = FastAPI(title="SecureDocs - TechCorp S.A.")
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.on_event("startup")
def startup_event():
    poblar_bd()

# Esquemas de entrada
class LoginRequest(BaseModel):
    correo: str
    password: str

class UsuarioCreate(BaseModel):
    nombre: str
    correo: str
    password: str
    rol_id: int
    departamento_id: int
    nivel_seguridad: int = 1
    pais: str = "PERU"
    tipo_contrato: str = "INTERNO"
    estado: str = "ACTIVO"

class UsuarioUpdate(BaseModel):
    rol_id: Optional[int] = None
    departamento_id: Optional[int] = None
    nivel_seguridad: Optional[int] = None
    estado: Optional[str] = None

class DocumentoCreate(BaseModel):
    titulo: str
    descripcion: str
    nivel_confidencialidad: int = 1
    estado: str = "PENDIENTE"
    pais: str = "PERU"

class DocumentoUpdate(BaseModel):
    titulo: str
    descripcion: str

# Función central que encadena RBAC + ABAC + Auditoría
def autorizar_operacion(
    db: Session,
    usuario: Usuario,
    accion: str,
    documento: Optional[Documento],
    recurso_nombre: str,
    entorno: dict
):
    # Etapa 1: RBAC
    ok_rbac, msg_rbac = verificar_rbac(db, usuario, accion)
    if not ok_rbac:
        registrar_auditoria(db, usuario.correo, recurso_nombre, accion, "DENEGADO", msg_rbac)
        raise HTTPException(status_code=403, detail=msg_rbac)

    # Etapa 2: ABAC
    ok_abac, msg_abac = evaluar_abac(usuario, documento, accion, entorno)
    if not ok_abac:
        registrar_auditoria(db, usuario.correo, recurso_nombre, accion, "DENEGADO", msg_abac)
        raise HTTPException(status_code=403, detail=msg_abac)

    # Permitido
    registrar_auditoria(db, usuario.correo, recurso_nombre, accion, "PERMITIDO", f"{msg_rbac} | {msg_abac}")

@app.get("/")
def home():
    return FileResponse("static/index.html")

# --- 1. AUTENTICACIÓN ---
@app.post("/auth/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(Usuario).filter(Usuario.correo == data.correo, Usuario.password == data.password).first()
    if not user:
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")
    if user.estado.upper() != "ACTIVO":
        registrar_auditoria(db, user.correo, "SISTEMA", "LOGIN", "DENEGADO", f"Usuario en estado {user.estado}")
        raise HTTPException(status_code=403, detail=f"Acceso denegado: Usuario {user.estado}")

    token = crear_token(user)
    return {
        "access_token": token,
        "usuario": {
            "id": user.id,
            "nombre": user.nombre,
            "correo": user.correo,
            "rol": user.rol.nombre,
            "departamento": user.departamento.nombre,
            "nivel_seguridad": user.nivel_seguridad,
            "pais": user.pais,
            "tipo_contrato": user.tipo_contrato,
            "estado": user.estado
        }
    }

# --- 2. USUARIOS ---
@app.get("/usuarios")
def listar_usuarios(
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    autorizar_operacion(db, user, "GESTIONAR_USUARIOS", None, "usuarios", {})
    lista = db.query(Usuario).all()
    return [
        {
            "id": u.id, "nombre": u.nombre, "correo": u.correo,
            "rol": u.rol.nombre, "departamento": u.departamento.nombre,
            "nivel_seguridad": u.nivel_seguridad, "estado": u.estado
        } for u in lista
    ]

@app.post("/usuarios")
def crear_usuario(
    datos: UsuarioCreate,
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    autorizar_operacion(db, user, "GESTIONAR_USUARIOS", None, "usuarios", {})
    nuevo = Usuario(**datos.dict())
    db.add(nuevo)
    db.commit()
    return {"mensaje": "Usuario creado correctamente"}

@app.put("/usuarios/{id}")
def actualizar_usuario(
    id: int,
    datos: UsuarioUpdate,
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    autorizar_operacion(db, user, "ASIGNAR_ROLES", None, f"usuario-{id}", {})
    obj = db.query(Usuario).filter(Usuario.id == id).first()
    if not obj:
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    for k, v in datos.dict(exclude_unset=True).items():
        setattr(obj, k, v)
    db.commit()
    return {"mensaje": "Usuario actualizado"}

# --- 3. DOCUMENTOS ---
@app.get("/documentos")
def listar_documentos(
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    # Devuelve el catálogo para que el usuario intente abrirlos y probar RBAC/ABAC al consultar cada uno
    docs = db.query(Documento).all()
    return [
        {
            "id": d.id,
            "titulo": d.titulo,
            "departamento": d.departamento.nombre,
            "nivel_confidencialidad": d.nivel_confidencialidad,
            "estado": d.estado,
            "pais": d.pais,
            "propietario": d.propietario.nombre
        } for d in docs
    ]

@app.get("/documentos/{id}")
def ver_documento(
    id: int,
    x_hora: Optional[str] = Header(None),
    x_ubicacion: Optional[str] = Header("PERU"),
    x_dispositivo: Optional[str] = Header("CORPORATIVO"),
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    doc = db.query(Documento).filter(Documento.id == id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Documento no encontrado")

    entorno = {"hora": x_hora, "ubicacion": x_ubicacion, "dispositivo": x_dispositivo}
    autorizar_operacion(db, user, "CONSULTAR", doc, f"documento-{doc.id} ({doc.titulo})", entorno)
    return {
        "id": doc.id,
        "titulo": doc.titulo,
        "descripcion": doc.descripcion,
        "departamento": doc.departamento.nombre,
        "nivel_confidencialidad": doc.nivel_confidencialidad,
        "estado": doc.estado,
        "propietario": doc.propietario.nombre
    }

@app.post("/documentos")
def crear_documento(
    datos: DocumentoCreate,
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    autorizar_operacion(db, user, "CREAR", None, f"nuevo-documento ({datos.titulo})", {})
    nuevo = Documento(
        titulo=datos.titulo,
        descripcion=datos.descripcion,
        propietario_id=user.id,
        departamento_id=user.departamento_id,
        nivel_confidencialidad=datos.nivel_confidencialidad,
        estado=datos.estado,
        pais=datos.pais
    )
    db.add(nuevo)
    db.commit()
    return {"mensaje": "Documento creado correctamente"}

@app.put("/documentos/{id}")
def modificar_documento(
    id: int,
    datos: DocumentoUpdate,
    x_hora: Optional[str] = Header(None),
    x_ubicacion: Optional[str] = Header("PERU"),
    x_dispositivo: Optional[str] = Header("CORPORATIVO"),
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    doc = db.query(Documento).filter(Documento.id == id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Documento no encontrado")

    entorno = {"hora": x_hora, "ubicacion": x_ubicacion, "dispositivo": x_dispositivo}
    autorizar_operacion(db, user, "MODIFICAR", doc, f"documento-{doc.id} ({doc.titulo})", entorno)
    doc.titulo = datos.titulo
    doc.descripcion = datos.descripcion
    db.commit()
    return {"mensaje": "Documento modificado exitosamente"}

@app.delete("/documentos/{id}")
def eliminar_documento(
    id: int,
    x_hora: Optional[str] = Header(None),
    x_ubicacion: Optional[str] = Header("PERU"),
    x_dispositivo: Optional[str] = Header("CORPORATIVO"),
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    doc = db.query(Documento).filter(Documento.id == id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Documento no encontrado")

    entorno = {"hora": x_hora, "ubicacion": x_ubicacion, "dispositivo": x_dispositivo}
    autorizar_operacion(db, user, "ELIMINAR", doc, f"documento-{doc.id} ({doc.titulo})", entorno)
    db.delete(doc)
    db.commit()
    return {"mensaje": "Documento eliminado exitosamente"}

@app.post("/documentos/{id}/aprobar")
def aprobar_documento(
    id: int,
    x_hora: Optional[str] = Header(None),
    x_ubicacion: Optional[str] = Header("PERU"),
    x_dispositivo: Optional[str] = Header("CORPORATIVO"),
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    doc = db.query(Documento).filter(Documento.id == id).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Documento no encontrado")

    entorno = {"hora": x_hora, "ubicacion": x_ubicacion, "dispositivo": x_dispositivo}
    autorizar_operacion(db, user, "APROBAR", doc, f"documento-{doc.id} ({doc.titulo})", entorno)
    doc.estado = "APROBADO"
    db.commit()
    return {"mensaje": "Documento aprobado exitosamente"}

# --- 4. AUDITORÍA ---
@app.get("/auditoria")
def ver_auditoria(
    user: Usuario = Depends(obtener_usuario_actual),
    db: Session = Depends(get_db)
):
    autorizar_operacion(db, user, "VER_AUDITORIA", None, "auditoria", {})
    registros = db.query(Auditoria).order_by(Auditoria.id.desc()).all()
    return [
        {
            "id": a.id,
            "usuario": a.usuario,
            "recurso": a.recurso,
            "accion": a.accion,
            "fecha": a.fecha.strftime("%Y-%m-%d %H:%M:%S"),
            "resultado": a.resultado,
            "motivo": a.motivo
        } for a in registros
    ]