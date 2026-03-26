import crud
from database import Base, SessionLocal, engine

Base.metadata.create_all(bind=engine)


def init_db():
    db = SessionLocal()

    if not crud.get_role_by_name(db, "user"):
        crud.create_role(db, "user", "Regular User")

    if not crud.get_role_by_name(db, "admin"):
        crud.create_role(db, "admin", "Admin User")

    if not crud.get_role_by_name(db, "moderator"):
        crud.create_role(db, "moderator", "Moderator")

    db.close()

    print("Database initialized successfully")


if __name__ == "__main__":
    init_db()
