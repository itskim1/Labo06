from datetime import datetime
from database import Usuario, Documento


def evaluar_abac(
    usuario: Usuario,
    documento: Documento | None,
    accion: str,
    entorno: dict
) -> tuple[bool, str]:
    """
    Motor centralizado de políticas ABAC.
    Evalúa Usuario + Recurso + Acción + Entorno.
    """
    rol_nombre = usuario.rol.nombre.upper()

    # Política 7 — Estado del usuario (aplica a toda operación)
    if usuario.estado.upper() != "ACTIVO":
        return False, f"Denegado por ABAC (Política 7): Usuario en estado {usuario.estado}"

    # Si la operación no involucra un documento específico (ej. listar o crear), pasa ABAC básico
    if documento is None:
        return True, "ABAC Permitido (Sin recurso específico)"

    # Política 8 — Invitados (deben cumplir las 3 condiciones simultáneamente)
    if rol_nombre == "INVITADO":
        if not (
            usuario.tipo_contrato.upper() == "EXTERNO"
            and documento.nivel_confidencialidad <= 1
            and documento.estado.upper() == "PUBLICADO"
        ):
            return False, "Denegado por ABAC (Política 8): Invitado solo accede a documentos públicos (nivel <= 1) con contrato EXTERNO"

    # Política 1 — Departamento (Empleados, Supervisores y Gerentes solo acceden a su área; Admin y Auditor tienen visión global)
    if rol_nombre not in ["ADMINISTRADOR", "AUDITOR"]:
        if usuario.departamento_id != documento.departamento_id:
            return False, f"Denegado por ABAC (Política 1): Departamento usuario ({usuario.departamento.nombre}) != documento ({documento.departamento.nombre})"

    # Política 2 — Nivel de seguridad
    if usuario.nivel_seguridad < documento.nivel_confidencialidad:
        return False, f"Denegado por ABAC (Política 2): Nivel seguridad ({usuario.nivel_seguridad}) < confidencialidad ({documento.nivel_confidencialidad})"

    # Política 3 — Propiedad (solo aplica al MODIFICAR; Gerente y Administrador están exceptuados)
    if accion == "MODIFICAR" and rol_nombre not in ["GERENTE", "ADMINISTRADOR"]:
        if usuario.id != documento.propietario_id:
            return False, "Denegado por ABAC (Política 3): Solo el propietario puede modificar este documento"

    # Política 4 — Horario (08:00 a 18:00 para documentos con confidencialidad >= 4)
    if documento.nivel_confidencialidad >= 4:
        hora_str = entorno.get("hora") or datetime.now().strftime("%H:%M")
        hora_actual = datetime.strptime(hora_str, "%H:%M").time()
        inicio = datetime.strptime("08:00", "%H:%M").time()
        fin = datetime.strptime("18:00", "%H:%M").time()
        if not (inicio <= hora_actual <= fin):
            return False, f"Denegado por ABAC (Política 4): Documento nivel {documento.nivel_confidencialidad} fuera de horario autorizado (08:00-18:00, hora actual: {hora_str})"

    # Política 5 — País (documentos de Perú solo desde Perú)
    ubicacion = entorno.get("ubicacion", usuario.pais).upper()
    if documento.pais.upper() == "PERU" and (usuario.pais.upper() != "PERU" or ubicacion != "PERU"):
        return False, f"Denegado por ABAC (Política 5): Documento de PERU no accesible desde {ubicacion}"

    # Política 6 — Dispositivo (nivel 4 o 5 requiere dispositivo CORPORATIVO)
    if documento.nivel_confidencialidad >= 4:
        dispositivo = entorno.get("dispositivo", "PERSONAL").upper()
        if dispositivo != "CORPORATIVO":
            return False, f"Denegado por ABAC (Política 6): Documento nivel {documento.nivel_confidencialidad} requiere dispositivo CORPORATIVO (actual: {dispositivo})"

    return True, "ABAC Permitido: Todas las políticas cumplidas"