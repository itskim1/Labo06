from sqlalchemy.orm import Session
from database import Usuario, Permiso, RolPermiso


def verificar_rbac(db: Session, usuario: Usuario, accion: str) -> tuple[bool, str]:
    """
    Evalúa si el rol del usuario tiene permiso para ejecutar 'accion'.
    Retorna: (permitido: bool, motivo: str)
    """
    if not usuario.rol:
        return False, "Denegado por RBAC: Usuario sin rol asignado"

    permiso = db.query(Permiso).filter(Permiso.nombre == accion).first()
    if not permiso:
        return False, f"Denegado por RBAC: Operación '{accion}' no existe"

    relacion = db.query(RolPermiso).filter(
        RolPermiso.rol_id == usuario.rol_id,
        RolPermiso.permiso_id == permiso.id
    ).first()

    if relacion:
        return True, f"RBAC Permitido: Rol {usuario.rol.nombre} autorizado para {accion}"
    else:
        return False, f"Denegado por RBAC: El rol {usuario.rol.nombre} no tiene permiso para {accion}"