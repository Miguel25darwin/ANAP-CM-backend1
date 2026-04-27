from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

class Post(Base):
    __tablename__ = "posts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    image_url = Column(String, nullable=True)
    caption = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    # Relationships
    author = relationship("User", backref="social_posts")
    likes = relationship("SocialLike", back_populates="post", cascade="all, delete-orphan")
    comments = relationship("SocialComment", back_populates="post", cascade="all, delete-orphan")

class SocialLike(Base):
    __tablename__ = "social_likes"
    id = Column(Integer, primary_key=True, index=True)
    post_id = Column(Integer, ForeignKey("posts.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    
    # Contrainte unique pour éviter les doublons
    __table_args__ = (UniqueConstraint('user_id', 'post_id', name='_user_post_like_uc'),)

    post = relationship("Post", back_populates="likes")

class SocialComment(Base):
    __tablename__ = "social_comments"
    id = Column(Integer, primary_key=True, index=True)
    post_id = Column(Integer, ForeignKey("posts.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    post = relationship("Post", back_populates="comments")
    author = relationship("User", backref="social_comments")
