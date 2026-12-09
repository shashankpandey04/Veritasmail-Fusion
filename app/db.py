"""MongoDB connection, TTL index management, and collection helpers."""

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import PyMongoError
from config import Config

_client = None


def get_client():
    """Return a cached PyMongo MongoClient instance."""
    global _client
    if _client is None:
        _client = MongoClient(Config.MONGODB_URI, serverSelectionTimeoutMS=2500)
    return _client


def get_db():
    """Return the configured MongoDB database handle."""
    return get_client()[Config.DB_NAME]


def check_db_connection():
    """Return (ok: bool, message: str) indicating MongoDB health."""
    try:
        client = get_client()
        client.admin.command("ping")
        return True, f"Connected to MongoDB ({Config.DB_NAME})"
    except PyMongoError as exc:
        return False, f"MongoDB unavailable: {exc}"


def get_collections():
    """Return primary collections: investigations, knowledge_base, dns_cache, audit_logs."""
    db = get_db()
    return {
        "investigations": db["investigations"],
        "knowledge_base": db["knowledge_base"],
        "dns_cache": db["dns_cache"],
        "audit_logs": db["audit_logs"],
    }


def ensure_indexes():
    """Create MongoDB indexes including TTL on dns_cache."""
    cols = get_collections()
    cols["dns_cache"].create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)
    cols["dns_cache"].create_index([("cache_key", ASCENDING)], unique=True)
    cols["investigations"].create_index([("created_at", DESCENDING)])
    cols["audit_logs"].create_index([("timestamp", DESCENDING)])
