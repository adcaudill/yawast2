package lab;

public class Profile implements java.io.Serializable {
    private static final long serialVersionUID = 1L;
    public String name;
    public String role;
    public Profile(String name, String role) { this.name = name; this.role = role; }
}
