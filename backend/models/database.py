from sqlalchemy import create_engine, Column, Integer, String, Float, Boolean, JSON, DateTime
from sqlalchemy.orm import declarative_base, sessionmaker
from datetime import datetime

DATABASE_URL = "sqlite:///./backend/data.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class FlowModel(Base):
    __tablename__ = "flows"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(Float, index=True)
    eth_src = Column(String, index=True)
    eth_dst = Column(String, index=True)
    ipv4_src = Column(String, nullable=True)
    ipv4_dst = Column(String, nullable=True)
    ip_proto = Column(Integer, nullable=True)
    tcp_src = Column(Integer, nullable=True)
    tcp_dst = Column(Integer, nullable=True)
    udp_src = Column(Integer, nullable=True)
    udp_dst = Column(Integer, nullable=True)
    packet_count = Column(Integer)
    byte_count = Column(Integer)
    duration_sec = Column(Float)
    flow_id = Column(String, index=True, nullable=True)

class SecurityEventModel(Base):
    __tablename__ = "security_events"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(Float, index=True)
    eth_src = Column(String, index=True)
    eth_dst = Column(String, index=True)
    ipv4_src = Column(String, nullable=True)
    ipv4_dst = Column(String, nullable=True)
    ip_proto = Column(Integer, nullable=True)
    ai_probability = Column(Float)
    context_risk = Column(Float)
    historical_risk = Column(Float)
    final_risk_score = Column(Float)
    trust_state = Column(String)
    action = Column(String)
    flow_id = Column(String, index=True, nullable=True)
    shap_explanation = Column(JSON, nullable=True)

class MitigationModel(Base):
    __tablename__ = "mitigations"
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(Float, index=True)
    datapath_id = Column(Integer)
    eth_src = Column(String)
    eth_dst = Column(String)
    ipv4_src = Column(String, nullable=True)
    ipv4_dst = Column(String, nullable=True)
    ip_proto = Column(Integer, nullable=True)
    tcp_src = Column(Integer, nullable=True)
    tcp_dst = Column(Integer, nullable=True)
    udp_src = Column(Integer, nullable=True)
    udp_dst = Column(Integer, nullable=True)
    risk_score = Column(Float)
    priority = Column(Integer)
    hard_timeout = Column(Integer)
    action = Column(String)
    reason = Column(String)
    status = Column(String)

def init_db():
    Base.metadata.create_all(bind=engine)
