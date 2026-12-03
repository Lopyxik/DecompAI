"""Build directed call edges from statically resolved Ghidra references."""
from collections import defaultdict


def build(functions, finding_ids, matched_apis, notes):
    """Keep calls around functions of interest, or show resolved calls as neutral context."""
    nodes = {}
    edges = defaultdict(set)
    supporting_edges = set()
    api_ids = {}
    names = {fn["rva"]: fn["name"] for fn in functions}

    def function_node(rva, name):
        key = f"fn:{rva:x}"
        if key not in nodes:
            nodes[key] = dict(id=key, rva=rva, name=names.get(rva, name),
                              kind="suspicious" if rva in matched_apis else "context",
                              finding_ids=finding_ids.get(rva, []))
            if rva in notes:
                nodes[key]["reason"] = notes[rva]
        return key

    for fn in functions:
        rva = fn["rva"]
        for call in fn.get("calls", []):
            supports_match = False
            if call.get("external"):
                if matched_apis and rva not in matched_apis:
                    continue
                library = call.get("library", "")
                api = (library.lower(), call["name"])
                supports_match = api in matched_apis.get(rva, ())
                if api not in api_ids:
                    key = f"api:{len(api_ids)}"
                    api_ids[api] = key
                    nodes[key] = dict(id=key, kind="api", name=call["name"], library=library)
                target = api_ids[api]
            else:
                address = call.get("target_rva")
                if address is None or (matched_apis and rva not in matched_apis and address not in matched_apis):
                    continue
                target = function_node(address, call["name"])
            source = function_node(rva, fn["name"])
            edges[source, target].add(call["rva"])
            if supports_match:
                supporting_edges.add((source, target))
    return dict(mode="focused" if matched_apis else "resolved", nodes=list(nodes.values()), edges=[
        dict(source=source, target=target, sites=sorted(sites), supports_match=(source, target) in supporting_edges)
        for (source, target), sites in edges.items()])
