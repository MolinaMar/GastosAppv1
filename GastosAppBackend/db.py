from pymongo import MongoClient
import os

def get_db():
    mongo_uri = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
    mongo_db = os.environ.get("MONGO_DB", "gastosdb")
    client = MongoClient(mongo_uri)
    db = client[mongo_db]
    return db
