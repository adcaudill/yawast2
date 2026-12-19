#!/bin/bash
# Waits for the database, makes the tables, adds three items once, serves.
[ "$DB" = sqlite ] || until python -c "import socket; socket.create_connection(('db', 5432), 2)" 2>/dev/null; do sleep 1; done
python app.py migrate --run-syncdb
python app.py shell -c "
from vuln.models import Item
if not Item.objects.exists():
    Item.objects.create(name='lamp', color='red', data={'size': 'large'})
    Item.objects.create(name='mug', color='blue', data={'size': 'small'})
    Item.objects.create(name='desk', color='red', data={'size': 'large'})
"
exec python app.py runserver 0.0.0.0:8000
