package lab;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Member;
import java.lang.reflect.Modifier;
import ognl.MemberAccess;
import ognl.OgnlContext;

/** OGNL member access allowing everything, as older Struts configurations did. */
public class AllowAll implements MemberAccess {
    @Override
    public Object setup(OgnlContext context, Object target, Member member, String propertyName) {
        if (member instanceof AccessibleObject a && !Modifier.isPublic(member.getModifiers())) {
            a.setAccessible(true);
        }
        return null;
    }

    @Override
    public void restore(OgnlContext context, Object target, Member member, String propertyName, Object state) {}

    @Override
    public boolean isAccessible(OgnlContext context, Object target, Member member, String propertyName) {
        return true;
    }
}
