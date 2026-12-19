# A Flask app listing products with SQLAlchemy, sorted and grouped by what
# the request asks for, as list pages do. Before 1.3.0, SQLAlchemy turned a
# plain string given to order_by() or group_by() into SQL text as written
# (CVE-2019-7164, CVE-2019-7548); 1.3.0 refuses it.
from flask import Flask, request
from sqlalchemy import Column, Integer, String, create_engine, func
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

Base = declarative_base()


class Product(Base):
    __tablename__ = "products"
    id = Column(Integer, primary_key=True)
    name = Column(String(50))
    category = Column(String(50))


engine = create_engine("sqlite:////tmp/lab.db")
Base.metadata.create_all(engine)
Session = sessionmaker(bind=engine)
s = Session()
if not s.query(Product).count():
    s.add_all([Product(name="Lamp", category="home"), Product(name="Desk", category="office"), Product(name="Chair", category="office")])
    s.commit()

app = Flask(__name__)


@app.route("/")
def index():
    return '<html><body><a href="/products?sort=name">Products</a> <a href="/categories?group=category">Categories</a></body></html>'


@app.route("/products")
def products():
    rows = Session().query(Product).order_by(request.args.get("sort", "name")).all()
    return "<html><body><ul>" + "".join("<li>%s</li>" % p.name for p in rows) + "</ul></body></html>"


@app.route("/categories")
def categories():
    rows = Session().query(Product.category, func.count(Product.id)).group_by(request.args.get("group", "category")).all()
    return "<html><body><ul>" + "".join("<li>%s: %d</li>" % (c, n) for c, n in rows) + "</ul></body></html>"


app.run(host="0.0.0.0", port=3000)
