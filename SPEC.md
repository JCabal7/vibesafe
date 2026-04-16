# VibeSafe — "Is your vibe-coded app safe?"

## MVP (ship tonight)
- Single-page web app
- User uploads a .zip of their project
- Backend runs static security checks: exposed secrets, missing auth, raw SQL, plaintext PII, open CORS, hardcoded credentials, exposed .env
- Returns a color-coded safety scorecard (A-F) with plain-English explanations
- Non-technical audience — no code jargon

## Tech
- Frontend: single HTML file with vanilla JS + Tailwind CDN
- Backend: Python Flask (Render free tier)
- Checks: regex-based + basic pattern matching (no LLM needed for MVP)
- Deploy to Render

## Revenue model
- Free: 3 scans/month
- Pro $9/mo: unlimited scans, detailed reports, PDF export
- Business $29/mo: team scans, API access

## Why tonight
- HN front page signal (139 pts, 117 comments) from TODAY
- VibeDrift validates market at $15/mo but targets developers
- Zero product exists for non-technical vibe-coders
- First mover advantage is real right now
