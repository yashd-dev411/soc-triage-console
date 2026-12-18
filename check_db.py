import sqlite3
conn = sqlite3.connect('data/soc.db')
c = conn.cursor()
c.execute("SELECT name FROM sqlite_master WHERE type='table'")
for row in c.fetchall():
    print(f'Table: {row[0]}')
    c2 = conn.cursor()
    c2.execute(f'SELECT COUNT(*) FROM {row[0]}')
    print(f'  Rows: {c2.fetchone()[0]}')
    c2.execute(f'PRAGMA table_info({row[0]})')
    for col in c2.fetchall():
        print(f'  {col[1]} ({col[2]})')
    print()