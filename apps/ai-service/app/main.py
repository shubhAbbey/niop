from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="NIOP AI Runtime", version="0.1.0")

class AgentInvocation(BaseModel):
    tenant_id: str
    agent_id: str
    input: dict = Field(default_factory=dict)
    allowed_tool_ids: list[str] = Field(default_factory=list)
    correlation_id: str

@app.get("/health")
def health():
    return {"status": "ok", "mode": "scaffold", "llm_provider": "not_configured"}

@app.post("/v1/agents/invoke")
def invoke(request: AgentInvocation):
    # No model call and no tools are executed in this scaffold.
    # Production must authenticate service-to-service calls and revalidate grants in the tool broker.
    return {
        "status": "not_configured",
        "agent_id": request.agent_id,
        "tenant_id": request.tenant_id,
        "correlation_id": request.correlation_id,
        "message": "Agent runtime contract is available; configure a model adapter and evaluation suite."
    }
