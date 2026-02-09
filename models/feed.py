from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from core.database import Base

class ScamsFeed(Base):
    __tablename__ = "scams_feed"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, index=True)
    content = Column(Text)
    risk_level = Column(String) 
    author_id = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    likes_count = Column(Integer, default=0)
    comments_count = Column(Integer, default=0)

    # Relationships
    author = relationship("User", back_populates="posts")
    likes = relationship("FeedLike", back_populates="post", cascade="all, delete-orphan")
    comments = relationship("FeedComment", back_populates="post", cascade="all, delete-orphan")

class FeedLike(Base):
    __tablename__ = "feed_likes"
    id = Column(Integer, primary_key=True, index=True)
    post_id = Column(Integer, ForeignKey("scams_feed.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    
    post = relationship("ScamsFeed", back_populates="likes")

class FeedComment(Base):
    __tablename__ = "feed_comments"
    id = Column(Integer, primary_key=True, index=True)
    post_id = Column(Integer, ForeignKey("scams_feed.id"))
    user_id = Column(Integer, ForeignKey("users.id"))
    content = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    post = relationship("ScamsFeed", back_populates="comments")

class UserSubscription(Base):
    __tablename__ = "user_subscriptions"
    id = Column(Integer, primary_key=True, index=True)
    subscriber_id = Column(Integer, ForeignKey("users.id")) # L'utilisateur qui s'abonne
    author_id = Column(Integer, ForeignKey("users.id"))     # L'expert ou entité suivie
    created_at = Column(DateTime(timezone=True), server_default=func.now())
