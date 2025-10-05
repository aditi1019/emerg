from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field, EmailStr
from typing import List, Optional, Dict, Any
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from jose import JWTError, jwt
import os
import uuid
import logging
from pathlib import Path
from dotenv import load_dotenv
from enum import Enum

# Load environment variables
ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Security setup - use argon2 as it's more modern and doesn't have bcrypt limitations
pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")
security = HTTPBearer()
SECRET_KEY = os.environ.get("SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Create the main app
app = FastAPI(title="Flow Management System", version="1.0.0")
api_router = APIRouter(prefix="/api")

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Enums
class UserRole(str, Enum):
    admin = "admin"
    editor = "editor"
    viewer = "viewer"
    employee = "employee"

class TaskStatus(str, Enum):
    pending = "pending"
    in_progress = "in_progress"
    completed = "completed"
    overdue = "overdue"
    cancelled = "cancelled"

class FlowStatus(str, Enum):
    draft = "draft"
    active = "active"
    paused = "paused"
    archived = "archived"

class NodeType(str, Enum):
    trigger = "trigger"
    task = "task"
    condition = "condition"
    timer = "timer"
    notification = "notification"
    approval = "approval"

# Models
class User(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: EmailStr
    full_name: str
    org_id: str
    role: UserRole
    is_active: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
class UserCreate(BaseModel):
    email: EmailStr
    password: str
    full_name: str
    org_id: str
    role: UserRole = UserRole.employee

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class Organization(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    domain: Optional[str] = None
    settings: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
class OrganizationCreate(BaseModel):
    name: str
    domain: Optional[str] = None
    admin_email: EmailStr
    admin_password: str
    admin_name: str

class FlowNode(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    type: NodeType
    data: Dict[str, Any]
    position: Dict[str, float]

class FlowEdge(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source: str
    target: str
    type: str = "default"

class Flow(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    name: str
    description: Optional[str] = None
    nodes: List[FlowNode] = Field(default_factory=list)
    edges: List[FlowEdge] = Field(default_factory=list)
    status: FlowStatus = FlowStatus.draft
    created_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class FlowCreate(BaseModel):
    name: str
    description: Optional[str] = None
    nodes: List[FlowNode] = Field(default_factory=list)
    edges: List[FlowEdge] = Field(default_factory=list)

class Task(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    flow_id: Optional[str] = None
    title: str
    description: Optional[str] = None
    assignee_id: str
    status: TaskStatus = TaskStatus.pending
    priority: str = "medium"
    due_date: Optional[datetime] = None
    created_by: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    
class TaskCreate(BaseModel):
    title: str
    description: Optional[str] = None
    assignee_id: str
    priority: str = "medium"
    due_date: Optional[datetime] = None
    flow_id: Optional[str] = None

class TaskUpdate(BaseModel):
    status: Optional[TaskStatus] = None
    priority: Optional[str] = None
    due_date: Optional[datetime] = None
    description: Optional[str] = None

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class AttendanceRecord(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    org_id: str
    user_id: str
    check_in: datetime
    check_out: Optional[datetime] = None
    location: Optional[Dict[str, Any]] = None
    date: str = Field(default_factory=lambda: datetime.now(timezone.utc).date().isoformat())

# Utility functions
def verify_password(plain_password: str, hashed_password: str) -> bool:
    # Bcrypt has a 72 byte limit, so truncate if necessary
    return pwd_context.verify(plain_password[:72], hashed_password)

def get_password_hash(password: str) -> str:
    # Bcrypt has a 72 byte limit, so truncate if necessary
    return pwd_context.hash(password[:72])

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(credentials.credentials, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    
    user = await db.users.find_one({"email": email})
    if user is None:
        raise credentials_exception
    return User(**user)

def prepare_for_mongo(data):
    """Convert datetime objects to ISO strings for MongoDB"""
    if isinstance(data, dict):
        for key, value in data.items():
            if isinstance(value, datetime):
                data[key] = value.isoformat()
            elif isinstance(value, dict):
                data[key] = prepare_for_mongo(value)
            elif isinstance(value, list):
                data[key] = [prepare_for_mongo(item) if isinstance(item, dict) else item for item in value]
    return data

def parse_from_mongo(item):
    """Parse ISO strings back to datetime objects from MongoDB"""
    if isinstance(item, dict):
        for key, value in item.items():
            if key in ['created_at', 'updated_at', 'due_date', 'completed_at', 'check_in', 'check_out'] and isinstance(value, str):
                try:
                    item[key] = datetime.fromisoformat(value.replace('Z', '+00:00'))
                except:
                    pass
    return item

# Routes
@api_router.get("/")
async def root():
    return {"message": "Flow Management System API", "version": "1.0.0"}

@api_router.post("/organizations", response_model=Organization)
async def create_organization(org_data: OrganizationCreate):
    # Create organization
    org = Organization(name=org_data.name, domain=org_data.domain)
    org_dict = prepare_for_mongo(org.dict())
    await db.organizations.insert_one(org_dict)
    
    # Create admin user
    hashed_password = get_password_hash(org_data.admin_password)
    admin_user = User(
        email=org_data.admin_email,
        full_name=org_data.admin_name,
        org_id=org.id,
        role=UserRole.admin
    )
    user_dict = prepare_for_mongo(admin_user.dict())
    user_dict["password"] = hashed_password
    await db.users.insert_one(user_dict)
    
    return org

@api_router.post("/auth/login", response_model=Token)
async def login(user_data: UserLogin):
    user = await db.users.find_one({"email": user_data.email})
    if not user or not verify_password(user_data.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["email"]}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@api_router.get("/auth/me", response_model=User)
async def get_current_user_info(current_user: User = Depends(get_current_user)):
    return current_user

@api_router.post("/users", response_model=User)
async def create_user(user_data: UserCreate, current_user: User = Depends(get_current_user)):
    # Check if current user is admin
    if current_user.role != UserRole.admin:
        raise HTTPException(status_code=403, detail="Only admins can create users")
    
    # Check if user already exists
    existing_user = await db.users.find_one({"email": user_data.email})
    if existing_user:
        raise HTTPException(status_code=400, detail="User with this email already exists")
    
    hashed_password = get_password_hash(user_data.password)
    user = User(
        email=user_data.email,
        full_name=user_data.full_name,
        org_id=user_data.org_id,
        role=user_data.role
    )
    user_dict = prepare_for_mongo(user.dict())
    user_dict["password"] = hashed_password
    await db.users.insert_one(user_dict)
    
    return user

@api_router.get("/users", response_model=List[User])
async def get_users(current_user: User = Depends(get_current_user)):
    users_cursor = db.users.find({"org_id": current_user.org_id})
    users = []
    async for user in users_cursor:
        user = parse_from_mongo(user)
        users.append(User(**user))
    return users

@api_router.post("/flows", response_model=Flow)
async def create_flow(flow_data: FlowCreate, current_user: User = Depends(get_current_user)):
    flow = Flow(
        org_id=current_user.org_id,
        name=flow_data.name,
        description=flow_data.description,
        nodes=flow_data.nodes,
        edges=flow_data.edges,
        created_by=current_user.id
    )
    flow_dict = prepare_for_mongo(flow.dict())
    await db.flows.insert_one(flow_dict)
    return flow

@api_router.get("/flows", response_model=List[Flow])
async def get_flows(current_user: User = Depends(get_current_user)):
    flows_cursor = db.flows.find({"org_id": current_user.org_id})
    flows = []
    async for flow in flows_cursor:
        flow = parse_from_mongo(flow)
        flows.append(Flow(**flow))
    return flows

@api_router.get("/flows/{flow_id}", response_model=Flow)
async def get_flow(flow_id: str, current_user: User = Depends(get_current_user)):
    flow = await db.flows.find_one({"id": flow_id, "org_id": current_user.org_id})
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found")
    flow = parse_from_mongo(flow)
    return Flow(**flow)

@api_router.put("/flows/{flow_id}", response_model=Flow)
async def update_flow(flow_id: str, flow_data: FlowCreate, current_user: User = Depends(get_current_user)):
    flow = await db.flows.find_one({"id": flow_id, "org_id": current_user.org_id})
    if not flow:
        raise HTTPException(status_code=404, detail="Flow not found")
    
    update_data = flow_data.dict()
    update_data["updated_at"] = datetime.now(timezone.utc)
    update_data = prepare_for_mongo(update_data)
    
    await db.flows.update_one(
        {"id": flow_id, "org_id": current_user.org_id},
        {"$set": update_data}
    )
    
    updated_flow = await db.flows.find_one({"id": flow_id, "org_id": current_user.org_id})
    updated_flow = parse_from_mongo(updated_flow)
    return Flow(**updated_flow)

@api_router.post("/tasks", response_model=Task)
async def create_task(task_data: TaskCreate, current_user: User = Depends(get_current_user)):
    task = Task(
        org_id=current_user.org_id,
        title=task_data.title,
        description=task_data.description,
        assignee_id=task_data.assignee_id,
        priority=task_data.priority,
        due_date=task_data.due_date,
        flow_id=task_data.flow_id,
        created_by=current_user.id
    )
    task_dict = prepare_for_mongo(task.dict())
    await db.tasks.insert_one(task_dict)
    return task

@api_router.get("/tasks", response_model=List[Task])
async def get_tasks(current_user: User = Depends(get_current_user)):
    # Return tasks for current user's organization
    tasks_cursor = db.tasks.find({"org_id": current_user.org_id})
    tasks = []
    async for task in tasks_cursor:
        task = parse_from_mongo(task)
        tasks.append(Task(**task))
    return tasks

@api_router.get("/tasks/my", response_model=List[Task])
async def get_my_tasks(current_user: User = Depends(get_current_user)):
    # Return tasks assigned to current user
    tasks_cursor = db.tasks.find({"assignee_id": current_user.id})
    tasks = []
    async for task in tasks_cursor:
        task = parse_from_mongo(task)
        tasks.append(Task(**task))
    return tasks

@api_router.put("/tasks/{task_id}", response_model=Task)
async def update_task(task_id: str, task_update: TaskUpdate, current_user: User = Depends(get_current_user)):
    task = await db.tasks.find_one({"id": task_id, "org_id": current_user.org_id})
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    
    update_data = task_update.dict(exclude_unset=True)
    if task_update.status == TaskStatus.completed:
        update_data["completed_at"] = datetime.now(timezone.utc)
    
    update_data = prepare_for_mongo(update_data)
    
    await db.tasks.update_one(
        {"id": task_id, "org_id": current_user.org_id},
        {"$set": update_data}
    )
    
    updated_task = await db.tasks.find_one({"id": task_id, "org_id": current_user.org_id})
    updated_task = parse_from_mongo(updated_task)
    return Task(**updated_task)

@api_router.post("/attendance/checkin")
async def check_in(location_data: Optional[Dict] = None, current_user: User = Depends(get_current_user)):
    # Check if user already checked in today
    today = datetime.now(timezone.utc).date().isoformat()
    existing_record = await db.attendance.find_one({
        "user_id": current_user.id,
        "date": today,
        "check_out": None
    })
    
    if existing_record:
        raise HTTPException(status_code=400, detail="Already checked in today")
    
    attendance = AttendanceRecord(
        org_id=current_user.org_id,
        user_id=current_user.id,
        check_in=datetime.now(timezone.utc),
        location=location_data
    )
    
    attendance_dict = prepare_for_mongo(attendance.dict())
    await db.attendance.insert_one(attendance_dict)
    
    return {"message": "Checked in successfully", "time": attendance.check_in}

@api_router.post("/attendance/checkout")
async def check_out(current_user: User = Depends(get_current_user)):
    # Find today's active check-in record
    today = datetime.now(timezone.utc).date().isoformat()
    record = await db.attendance.find_one({
        "user_id": current_user.id,
        "date": today,
        "check_out": None
    })
    
    if not record:
        raise HTTPException(status_code=400, detail="No active check-in found for today")
    
    checkout_time = datetime.now(timezone.utc)
    await db.attendance.update_one(
        {"id": record["id"]},
        {"$set": {"check_out": checkout_time.isoformat()}}
    )
    
    return {"message": "Checked out successfully", "time": checkout_time}

@api_router.get("/dashboard/stats")
async def get_dashboard_stats(current_user: User = Depends(get_current_user)):
    # Get organization statistics
    total_flows = await db.flows.count_documents({"org_id": current_user.org_id})
    total_tasks = await db.tasks.count_documents({"org_id": current_user.org_id})
    pending_tasks = await db.tasks.count_documents({"org_id": current_user.org_id, "status": "pending"})
    completed_tasks = await db.tasks.count_documents({"org_id": current_user.org_id, "status": "completed"})
    total_users = await db.users.count_documents({"org_id": current_user.org_id})
    
    # Get user's personal stats
    my_tasks = await db.tasks.count_documents({"assignee_id": current_user.id})
    my_pending = await db.tasks.count_documents({"assignee_id": current_user.id, "status": "pending"})
    
    return {
        "organization": {
            "total_flows": total_flows,
            "total_tasks": total_tasks,
            "pending_tasks": pending_tasks,
            "completed_tasks": completed_tasks,
            "total_users": total_users
        },
        "personal": {
            "my_tasks": my_tasks,
            "my_pending": my_pending
        }
    }

# Include router
app.include_router(api_router)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()