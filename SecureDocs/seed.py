from database import SessionLocal, init_db, Departamento, Rol, Permiso, RolPermiso, Usuario, Documento, Politica


def poblar_bd():
    init_db()
    db = SessionLocal()

    if db.query(Rol).first():
        db.close()
        return

    # 1. Departamentos
    depts = {}
    for nombre in ["TI", "FINANZAS", "RRHH", "VENTAS", "EXTERNO"]:
        d = Departamento(nombre=nombre)
        db.add(d)
        db.flush()
        depts[nombre] = d.id

    # 2. Permisos (Operaciones de la Sección 4)
    permisos_lista = [
        "CREAR", "CONSULTAR", "MODIFICAR", "ELIMINAR",
        "APROBAR", "VER_AUDITORIA", "GESTIONAR_USUARIOS", "ASIGNAR_ROLES"
    ]
    perms = {}
    for p_nombre in permisos_lista:
        p = Permiso(nombre=p_nombre)
        db.add(p)
        db.flush()
        perms[p_nombre] = p.id

    # 3. Roles y Matriz RBAC exacta (Sección 4)
    matriz_rbac = {
        "ADMINISTRADOR": ("Administra usuarios, roles y configuraciones", permisos_lista),
        "GERENTE": ("Supervisa documentos de su área", ["CREAR", "CONSULTAR", "MODIFICAR", "ELIMINAR", "APROBAR", "VER_AUDITORIA"]),
        "SUPERVISOR": ("Revisa y aprueba documentos", ["CREAR", "CONSULTAR", "MODIFICAR", "APROBAR"]),
        "EMPLEADO": ("Crea y consulta documentos de su área", ["CREAR", "CONSULTAR", "MODIFICAR"]),
        "AUDITOR": ("Consulta documentos y registros de auditoría", ["CONSULTAR", "VER_AUDITORIA"]),
        "INVITADO": ("Acceso temporal a determinados documentos", ["CONSULTAR"])
    }

    roles = {}
    for r_nombre, (desc, lista_p) in matriz_rbac.items():
        r = Rol(nombre=r_nombre, descripcion=desc)
        db.add(r)
        db.flush()
        roles[r_nombre] = r.id
        for p_nom in lista_p:
            db.add(RolPermiso(rol_id=r.id, permiso_id=perms[p_nom]))

    # 4. Usuarios de prueba (clave para todos: 1234)
    usuarios_data = [
        ("Admin General", "admin@techcorp.com", "1234", "ADMINISTRADOR", "TI", 5, "PERU", "INTERNO", "ACTIVO"),
        ("Laura Gerente", "gerente@techcorp.com", "1234", "GERENTE", "FINANZAS", 5, "PERU", "INTERNO", "ACTIVO"),
        ("Carlos Ruiz", "supervisor@techcorp.com", "1234", "SUPERVISOR", "FINANZAS", 4, "PERU", "INTERNO", "ACTIVO"),
        ("Pedro Empleado", "empleado@techcorp.com", "1234", "EMPLEADO", "FINANZAS", 2, "PERU", "INTERNO", "ACTIVO"),
        ("Sofia Auditora", "auditor@techcorp.com", "1234", "AUDITOR", "TI", 5, "PERU", "INTERNO", "ACTIVO"),
        ("Luis Invitado", "invitado@externo.com", "1234", "INVITADO", "EXTERNO", 1, "PERU", "EXTERNO", "ACTIVO"),
        ("Mario Inactivo", "inactivo@techcorp.com", "1234", "EMPLEADO", "FINANZAS", 3, "PERU", "INTERNO", "INACTIVO"),
    ]

    users = {}
    for nom, mail, pwd, rol_n, dep_n, niv, pais, cont, est in usuarios_data:
        u = Usuario(
            nombre=nom, correo=mail, password=pwd,
            rol_id=roles[rol_n], departamento_id=depts[dep_n],
            nivel_seguridad=niv, pais=pais, tipo_contrato=cont, estado=est
        )
        db.add(u)
        db.flush()
        users[mail] = u.id

    # 5. Documentos de prueba para cubrir todos los escenarios
    docs_data = [
        ("Manual Público Corporativo", "Guía general abierta", users["admin@techcorp.com"], depts["FINANZAS"], 1, "PUBLICADO", "PERU"),
        ("Reporte Mensual Finanzas", "Gastos operativos nivel 2", users["empleado@techcorp.com"], depts["FINANZAS"], 2, "PENDIENTE", "PERU"),
        ("Presupuesto Anual 2027", "Proyección financiera", users["supervisor@techcorp.com"], depts["FINANZAS"], 3, "PENDIENTE", "PERU"),
        ("Planilla Ejecutiva RRHH", "Sueldos área RRHH", users["admin@techcorp.com"], depts["RRHH"], 3, "APROBADO", "PERU"),
        ("Auditoría Fiscal Confidencial", "Documento nivel 4", users["gerente@techcorp.com"], depts["FINANZAS"], 4, "APROBADO", "PERU"),
        ("Fusión Estratégica Secreta", "Documento ultrasecreto nivel 5", users["gerente@techcorp.com"], depts["FINANZAS"], 5, "APROBADO", "PERU"),
    ]

    for tit, desc, prop, dep_i, niv_c, est_d, pais_d in docs_data:
        db.add(Documento(
            titulo=tit, descripcion=desc, propietario_id=prop,
            departamento_id=dep_i, nivel_confidencialidad=niv_c,
            estado=est_d, pais=pais_d
        ))

    # 6. Catálogo de Políticas ABAC en BD
    politicas = [
        ("P1_DEPTO", "Departamento", "usuario.departamento == documento.departamento"),
        ("P2_NIVEL", "Nivel de seguridad", "usuario.nivel_seguridad >= documento.nivel_confidencialidad"),
        ("P3_PROPIEDAD", "Propiedad", "usuario.id == documento.propietario (excepto Gerente/Admin)"),
        ("P4_HORARIO", "Horario", "Confidencialidad >= 4 solo entre 08:00 y 18:00"),
        ("P5_PAIS", "País", "Documentos de PERU solo desde PERU"),
        ("P6_DISPOSITIVO", "Dispositivo", "Confidencialidad >= 4 solo en dispositivo CORPORATIVO"),
        ("P7_ESTADO", "Estado del usuario", "usuario.estado == ACTIVO"),
        ("P8_INVITADOS", "Invitados", "EXTERNO + nivel <= 1 + PUBLICADO"),
    ]
    for cod, nom, desc in politicas:
        db.add(Politica(codigo=cod, nombre=nom, descripcion=desc))

    db.commit()
    db.close()


if __name__ == "__main__":
    poblar_bd()
    print("Base de datos poblada correctamente.")