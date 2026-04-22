from fastapi import FastAPI, Depends, HTTPException, status, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import create_engine, Column, Integer, String, ForeignKey
from sqlalchemy.orm import sessionmaker, declarative_base, Session, relationship
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
import jwt
import datetime
from typing import Annotated

#Cấu hình database và bảo mật
SECRET_KEY = "super_secret_key_2026"
ALGORITHM = "HS256"

#Cấu hình SQLite
SQLALCHEMY_DATABASE_URL = "sqlite:///./todo.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

#Database models (sqlAlchemy)
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    todos = relationship("Todo", back_populates="owner")
    
class Todo(Base):
    __tablename__ = "todos"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    description = Column(String)
    owner_id = Column(Integer, ForeignKey("users.id"))
    owner = relationship("User", back_populates="todos")
    
Base.metadata.create_all(bind=engine)

#Schemas (Pydantic - Validate Input/Output)
class UserRegister(BaseModel):
    name: str
    email: EmailStr
    password: str
    
class UserLogin(BaseModel):
    email: EmailStr
    password: str

class TodoCreate(BaseModel):
    title: str
    description: str
    
class TodoUpdate(BaseModel):
    title: str
    description: str
    
class TodoResponse(BaseModel):
    id: int
    title: str
    description: str
    
#Hàm tiện ích và xác thực
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        
db_dependency = Annotated[Session, Depends(get_db)]

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_acess_token(data: dict):
    to_encode = data.copy()
    expire = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(credentials: Annotated[HTTPAuthorizationCredentials, Depends(security)], db: db_dependency):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("sub")
        if user_id is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return user

#API endpoints
app = FastAPI(title="Todo API 2026")

@app.post("/register")
def register(user: UserRegister, db: db_dependency):
    db_user = db.query(User).filter(User.email == user.email).firsrt()
    if db_user:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = get_password_hash(user.password)
    new_user = User(name=user.name, email=user.email, hashed_password=hashed_password)
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    token = create_acess_token(data={"sub": new_user.id})
    return {"token": token}

@app.post("/login")
def login(user: UserLogin, db:db_dependency):
    db_user = db.query(User).filter(User.email == user.email).first()
    if not db_user or not verify_password(user.password, db_user.hased_password):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    token = create_acess_token(data={"sub": db_user.id})
    return {"token": token}

@app.post("/todos", response_model=TodoResponse)
def create_todo(todo: TodoCreate, db: db_dependency, current_user: User = Depends(get_current_user)):
    new_todo = Todo(title=todo.title, description=todo.description, owner_id=current_user.id)
    db.add(new_todo)
    db.commit()
    db.refresh(new_todo)
    return new_todo 

@app.get("/todos")
def get_todos(db: db_dependency, current_user: User = Depends(get_current_user), page: int = Query(1, ge=1), limit: int = Query(1, ge=1)):
    offset = (page -1) * limit 
    total = db.query(Todo).filter(Todo.owner_id == current_user.id).count()
    todos = db.query(Todo).filter(Todo.owner_id == current_user.id).offset(offset).limit(limit).all() 
    
    return {
        "data": [{"id": t.id, "title": t.title, "description": t.description} for t in todos],
        "page": page,
        "limit": limit,
        "total": total
    } 
    
@app.put("/todos/{todo_id}", response_model=TodoResponse)
def update_todo(to_id: int, todo_update: TodoCreate, db: db_dependency, current_user: User = Depends(get_current_user)):
    todo = db.query(Todo).filter(Todo.id == todo_id).first()
    if not todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    if todo.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden") # Bắt buộc theo requirements
    
    todo.title = todo_update.title
    todo.description = todo_update.description
    db.commit()
    db.refresh(todo)
    return todo

@app.delete("/todos/{todo_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_todo(todo_id: int, db: db_dependency, current_user: User = Depends(get_current_user)):
    todo = db.query(Todo).filter(Todo.id == todo_id).first()
    if not todo:
        raise HTTPException(status_code=404, detail="Todo not found")
    if todo.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="Forbidden")
    
    db.delete(todo)
    db.commit()
    return