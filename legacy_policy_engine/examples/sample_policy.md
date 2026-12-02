# Sample PACA policy

This is an example policy for the experimental legacy policy DSL:

```text
permit readFile when user.role == admin and user.department == engineering with obligation audit_log(user.id)
```

It demonstrates a permit effect, two attribute conditions, and an audit obligation.
