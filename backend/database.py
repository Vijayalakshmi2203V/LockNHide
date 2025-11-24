# database.py
import mysql.connector
from mysql.connector import Error
import os
from dotenv import load_dotenv

load_dotenv()

class Database:
    def __init__(self):
        self.host = os.getenv('DB_HOST', 'localhost')
        self.user = os.getenv('DB_USER', 'root')
        self.password = os.getenv('DB_PASSWORD', '')
        self.database = os.getenv('DB_NAME', 'secure_file_sharing')
        self.connection = None
        self.connect()

    def connect(self):
        """Establish database connection"""
        try:
            self.connection = mysql.connector.connect(
                host=self.host,
                user=self.user,
                password=self.password,
                database=self.database,
                autocommit=True
            )
            print("✅ Database connection established")
        except Error as e:
            print(f"❌ Database connection failed: {e}")
            raise e

    def execute_query(self, query, params=None, fetch=False, fetch_one=False):
        """Execute database query"""
        try:
            cursor = self.connection.cursor(dictionary=True)
            cursor.execute(query, params or ())
            
            if fetch:
                result = cursor.fetchall()
                cursor.close()
                return result
            elif fetch_one:
                result = cursor.fetchone()
                cursor.close()
                return result
            else:
                last_id = cursor.lastrowid
                cursor.close()
                return last_id
                
        except Error as e:
            print(f"❌ Query execution failed: {e}")
            print(f"Query: {query}")
            print(f"Params: {params}")
            return None

    def close(self):
        """Close database connection"""
        if self.connection:
            self.connection.close()
            print("✅ Database connection closed")