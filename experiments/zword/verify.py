"""Optional synthetic-only Linux x86_64 Zword lab. No Rust engine or v3 manifest changes."""
from pathlib import Path
import argparse, hashlib, json, os, select, subprocess
HERE=Path(__file__).resolve().parent
VERSION="0.2.7 (commit 9b04013f2ab5, x86_64-unknown-linux-gnu)"
def digest(data):return hashlib.sha256(data).hexdigest()
def validate_rows(binary,rows,expected):
    if [row["bytes"] for row in rows]!=expected:raise ValueError("Unexpected instruction bytes")
    for row in rows:
        start=row["file_offset"];size=row["size"]
        if not isinstance(start,int) or not isinstance(size,int) or start<0 or size<1 or start+size>len(binary):raise ValueError("Out-of-range evidence")
        if binary[start:start+size].hex()!=row["bytes"]:raise ValueError("Evidence offset mismatch")
    return len(rows)
def run(zword,out):
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    sample=out/"samples";sample.mkdir(); home=out/"home";home.mkdir()
    env={"PATH":"/usr/bin:/bin","HOME":str(home),"XDG_CONFIG_HOME":str(home)}
    if VERSION not in subprocess.check_output([str(zword),"--version"],env=env,timeout=10,text=True):raise ValueError("Unapproved Zword version")
    subprocess.run(["as","--64",str(HERE/"pilot.s"),"-o",str(out/"pilot.o")],env=env,check=True,timeout=10)
    binary=sample/"pilot.elf"
    subprocess.run(["ld","-o",str(binary),str(out/"pilot.o")],env=env,check=True,timeout=10)
    subprocess.run([str(binary)],check=True,timeout=5,env=env)
    data=binary.read_bytes();bid=digest(data)
    expected=json.loads((HERE/"expected.json").read_text(encoding="utf-8"))
    (out/"outside.txt").write_text("Synthetic import-boundary control",encoding="utf-8")
    with (out/"mcp.stderr").open("wb") as err:
        proc=subprocess.Popen([str(zword),"--store",str(out/"store"),"--import-root",str(sample),"--tools","import_artifact,find_function,decompile","--max-input-bytes","1048576"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,bufsize=0,env=env)
        i=0
        def rpc(method,params=None,notice=False):
            nonlocal i
            i+=1;request={"jsonrpc":"2.0","method":method,"params":params or {}}
            if not notice:request["id"]=i
            proc.stdin.write((json.dumps(request)+"\n").encode())
            if notice:return None
            if not select.select([proc.stdout],[],[],30)[0]:raise TimeoutError(method)
            reply=json.loads(proc.stdout.readline(1_048_576))
            if reply.get("id")!=i or "error" in reply:raise ValueError("Unexpected RPC response")
            return reply["result"]
        def call(tool,args,allow_error=False):
            answer=rpc("tools/call",{"name":tool,"arguments":args})
            payload=json.loads(answer["content"][0]["text"])
            if answer.get("isError") and not allow_error:raise ValueError(tool)
            return payload
        try:
            init=rpc("initialize",{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"dfir-zword-synthetic","version":"0.1"}})
            if init["serverInfo"]["version"]!=VERSION:raise ValueError("Server build differs")
            rpc("notifications/initialized",notice=True)
            tools=sorted(t["name"] for t in rpc("tools/list")["tools"])
            if tools!=["decompile","find_function","import_artifact"]:raise ValueError("Tool list not restricted")
            imported=call("import_artifact",{"path":"pilot.elf"})
            if imported["status"]!="complete" or imported["binary_id"]!=bid:raise ValueError("Import digest differs")
            results={}
            for name,expect in expected.items():
                found=call("find_function",{"binary_id":bid,"name":name})
                if found["total"]!=1 or found["matches"][0]["name"]!=name:raise ValueError("Function identity differs")
                decomp=call("decompile",{"binary_id":bid,"name":name,"instruction_limit":len(expect["bytes"])})
                if decomp["status"]!="complete" or expect["expression"] not in decomp["pseudocode"]:raise ValueError("Expected narrowly scoped expression differs")
                evidence=decomp["instruction_evidence"]
                if evidence["source"]!="original_file_bytes" or not evidence["observed"] or evidence["truncated"]:raise ValueError("Missing byte provenance")
                count=validate_rows(data,evidence["rows"],expect["bytes"])
                results[name]={"find_status":found["status"],"find_partial":found.get("partial_reasons",{}),"decompile_status":decomp["status"],"pseudocode_inferred":decomp["pseudocode"],"artifact_id":decomp["decompilation"]["artifact_id"],"observed_rows":evidence["rows"],"verified_original_byte_rows":count}
            deny=call("import_artifact",{"path":"../outside.txt"},allow_error=True)
            if deny.get("status")!="failed":raise ValueError("Outside-root request not rejected")
            receipt={"schema":"dfir-zword-synthetic/v0.1","zword":VERSION,"source_sha256":digest((HERE/"pilot.s").read_bytes()),"input_sha256":bid,"self_test_assertions":3,"function_results":results,"outside_root_denied":True,"scope":"Self-authored synthetic ELF only; observed bytes distinguished from inferred pseudocode; not a DFIR v3 receipt or production finding."}
            raw=(json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
            (out/"receipt.json").write_bytes(raw);(out/"receipt.sha256").write_text(digest(raw)+"  receipt.json\n",encoding="ascii")
            print("PASS synthetic assertions=3; function comparisons=2; byte rows=6; outside-root denied")
        finally:
            proc.stdin.close()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
        if proc.returncode!=0:raise ValueError("MCP exit not clean")
def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument("--zword-mcp",type=Path,required=True);a.add_argument("--output",type=Path,required=True)
    x=a.parse_args();run(x.zword_mcp.resolve(strict=True),x.output.resolve())
if __name__=="__main__":main()
