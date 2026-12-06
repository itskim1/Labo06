from sqlalchemy.orm import Session
from database import Auditoria


def registrar_auditoria(
    db: Session,
    usuario_correo: str,
    recurso: str,
    accion: str,
    resultado: str,
    motivo: str
):
    registro = Auditoria(
        usuario=usuario_correo,
        recurso=recurso,
        accion=accion,
        resultado=resultado,
        motivo=motivo
    )
    db.add(registro)
    db.commit()