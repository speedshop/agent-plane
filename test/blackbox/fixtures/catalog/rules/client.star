def check_template(template, routes):
    grants = template.get("grants", {})
    inference = grants.get("inference", {})
    allowed_routes = inference.get("routes", [])
    for rname in allowed_routes:
        r = routes.get(rname, {})
        tags = r.get("tags", [])
        if "usa-no-train" not in tags:
            fail("route " + rname + " is missing required tag usa-no-train in grants.inference.routes")


def filter_models(models, template, routes):
    best_date = {}
    for m in models:
        fam = m.get("family")
        dt = m.get("release_date")
        if fam and dt:
            if fam not in best_date or dt > best_date[fam]:
                best_date[fam] = dt

    out = []
    for m in models:
        fam = m.get("family")
        dt = m.get("release_date")
        if fam and dt and dt < best_date.get(fam, ""):
            continue
        out.append(m)
    return out
