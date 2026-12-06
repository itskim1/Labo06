from sqlalchemy import create_engine, Column, Integer, String, ForeignKey, DateTime, Text
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from datetime import datetime

DATABASE_URL = "sqlite:///./securedocs.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class Departamento(Base):
    __tablename__ = "departamentos"
    id = Column(Integer, primary_key=True, index=True)
    nombre = Column(String, unique=True, nullable=False)

class Rol(Base):
    __tablename__ = "roles"
    id = Column(Integer, primary_key=True, index=True)
    nombre = Column(String, unique=True, nullable=False)
    descripcion = Column(String)

class Permiso(Base):
    __tablename__ = "permisos"
    id = Column(Integer, primary_key=True, index=True)
    nombre = Column(String, unique=True, nullable=False)

class RolPermiso(Base):
    __tablename__ = "rol_permisos"
    id = Column(Integer, primary_key=True, index=True)
    rol_id = Column(Integer, ForeignKey("roles.id"))
    permiso_id = Column(Integer, ForeignKey("permisos.id"))

class Usuario(Base):
    __tablename__ = "usuarios"
    id = Column(Integer, primary_key=True, index=True)
    nombre = Column(String, nullable=False)
    correo = Column(String, unique=True, nullable=False)
    password = Column(String, nullable=False)
    rol_id = Column(Integer, ForeignKey("roles.id"))
    departamento_id = Column(Integer, ForeignKey("departamentos.id"))
    nivel_seguridad = Column(Integer, default=1)
    pais = Column(String, default="PERU")
    tipo_contrato = Column(String, default="INTERNO")
    estado = Column(String, default="ACTIVO")

    rol = relationship("Rol")
    departamento = relationship("Departamento")

class Documento(Base):
    __tablename__ = "documentos"
    id = Column(Integer, primary_key=True, index=True)
    titulo = Column(String, nullable=False)
    descripcion = Column(Text)
    propietario_id = Column(Integer, ForeignKey("usuarios.id"))
    departamento_id = Column(Integer, ForeignKey("departamentos.id"))
    nivel_confidencialidad = Column(Integer, default=1)
    estado = Column(String, default="PENDIENTE")
    pais = Column(String, default="PERU")
    fecha_creacion = Column(DateTime, default=datetime.now)

    propietario = relationship("Usuario")
    departamento = relationship("Departamento")

class Politica(Base):
    __tablename__ = "politicas"
    id = Column(Integer, primary_key=True, index=True)
    codigo = Column(String, unique=True)
    nombre = Column(String)
    descripcion = Column(String)
    activa = Column(Integer, default=1)

class Auditoria(Base):
    __tablename__ = "auditoria"
    id = Column(Integer, primary_key=True, index=True)
    usuario = Column(String)
    recurso = Column(String)
    accion = Column(String)
    fecha = Column(DateTime, default=datetime.now)
    resultado = Column(String)
    motivo = Column(String)

def init_db():
    Base.metadata.create_all(bind=engine)