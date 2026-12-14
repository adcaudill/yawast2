package lab;

import jakarta.jws.WebMethod;
import jakarta.jws.WebParam;
import jakarta.jws.WebService;
import jakarta.xml.ws.Endpoint;

// A catalog service on Apache CXF, which refuses a SOAPAction that doesn't
// match the body's operation (fixed for CVE-2012-3451).
@WebService(targetNamespace = "http://lab.test/catalog", serviceName = "Catalog")
public class Catalog {
    @WebMethod(action = "http://lab.test/catalog/GetProduct")
    public String getProduct(@WebParam(name = "id") String id) {
        return "product " + id;
    }

    @WebMethod(action = "http://lab.test/catalog/ListOrders")
    public String listOrders(@WebParam(name = "customer") String customer) {
        return "orders of " + customer;
    }

    public static void main(String[] args) throws Exception {
        Endpoint.publish("http://0.0.0.0:8080/catalog", new Catalog());
        Thread.currentThread().join();
    }
}
