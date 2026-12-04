from fastapi import FastAPI, Depends

app = FastAPI()


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/admin/users", dependencies=[Depends(current_user)])
def make_user():
    return {}
