.PHONY: db seed api web test eval demo
db:      ## local Postgres + Redis
	docker compose up -d db redis
seed:    ## schema + demo data (python -m scripts.seed --reset to rebuild)
	cd backend && python -m scripts.seed
api:     ## FastAPI on :8000 (spawns the MCP server itself)
	cd backend && uvicorn app.api.main:app --reload --port 8000
web:
	cd frontend && npm install && npm run dev
test:
	cd backend && ruff check . && pytest -q
eval:    ## guardrail red-team corpus
	cd backend && python -m evals.run_redteam
demo:    ## everything in containers, no API key needed
	docker compose up --build
