# SecureDocs — Sistema de Gestión de Expedientes con RBAC y ABAC

Aplicación web desarrollada para **TechCorp S.A.** que implementa un modelo de autorización híbrido en dos etapas (**RBAC + ABAC**) con trazabilidad completa mediante auditoría de seguridad.

## Arquitectura del Sistema
El sistema separa desacopladamente la autenticación, la autorización y la auditoría:
- `security/auth.py`: Autenticación basada en tokens JWT.
- `security/rbac_service.py`: Evaluación de permisos por rol (RBAC).
- `security/abac_engine.py`: Motor centralizado de 8 políticas dinámicas basadas en atributos de usuario, recurso y entorno (ABAC).
- `security/audit_service.py`: Registro de eventos permitidos y denegados.

## Requisitos Previos
- Python 3.10 o superior

## Instalación y Ejecución
1. Clonar el repositorio:
   ```bash
   git clone <URL_DE_TU_REPOSITORIO>
   cd SecureDocs
   ```
2. Instalar dependencias:
   ```bash
   pip install fastapi uvicorn sqlalchemy pyjwt passlib[bcrypt] python-multipart
   ```
3. Iniciar el servidor (la base de datos SQLite `securedocs.db` se crea y puebla automáticamente al arrancar):
   ```bash
   uvicorn main:app --reload
   ```
