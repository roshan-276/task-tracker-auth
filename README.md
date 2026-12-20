# Task Tracker with Sign-in (Capstone)

Task 04 for UpStartInterns. Users create an account, sign in, and only ever see their own tasks.

**Live URL:** https://task-tracker-auth-orjp.onrender.com/

Stack: Node.js, Express, SQLite (`better-sqlite3`), plain HTML/JS frontend.

## Requirements covered
- **Login with hashed passwords:** passwords are hashed with bcrypt (cost 10). Only the hash is stored.
- **Data scoped to the signed-in user:** every task query includes `user_id`. Asking for another user's task returns 404, the same as a missing one.
- **Deployed on a free tier:** see "Deploy" below.

## Run locally
Requires Node.js 18 or newer.

```
npm install
npm start
```

Open http://localhost:3000, create an account, and add tasks. The database file `app.db` is created on first run. In development a built-in fallback secret is used.

## Environment variables

| Name | Needed | Purpose |
|------|--------|---------|
| `JWT_SECRET` | In production | Long random string used to sign login cookies. The server refuses to start in production without it. |
| `NODE_ENV` | Set to `production` when deployed | Turns on secure cookies. |
| `PORT` | Optional | Set by the host. Defaults to 3000. |
| `DB_FILE` | Optional | Path of the SQLite file. |

## Deploy (Render, free web service)
1. Push this repo to GitHub.
2. On render.com, sign in with GitHub and choose **New** then **Web Service**, and pick this repo.
3. Set build command `npm install`, start command `npm start`, and instance type **Free**.
4. Add environment variables: `NODE_ENV` = `production`, `JWT_SECRET` = a long random string, `NODE_VERSION` = `20`.
5. Deploy. Render gives you a public `https://...onrender.com` URL.

`render.yaml` in the repo holds the same settings if you prefer to deploy as a Blueprint.

Free-tier notes: the service sleeps after a period of no traffic, so the first request can take about a minute. The free disk is not permanent, so the SQLite file (and all accounts and tasks) can reset when the service restarts or redeploys. For permanent data, move to a hosted database.

## Schema
- `users`: `id`, `email` (unique, case-insensitive), `password_hash`, `created_at`
- `tasks`: `id`, `user_id` (foreign key to users, deleted with the user), `title` (1 to 100 chars), `notes` (up to 500), `status` (`todo`/`doing`/`done`), `priority` (`low`/`medium`/`high`), `due_date` (`YYYY-MM-DD`), `created_at`

## API
Auth (JSON in, JSON out):

| Method | Path | What it does |
|--------|------|--------------|
| POST | /api/auth/register | Create an account and sign in (201, 400, 409) |
| POST | /api/auth/login | Sign in (200, 400, 401) |
| POST | /api/auth/logout | Sign out (204) |
| GET | /api/auth/me | Current user (200, 401) |

Tasks (all return 401 if not signed in):

| Method | Path | What it does |
|--------|------|--------------|
| GET | /api/tasks | List your tasks |
| POST | /api/tasks | Create a task (201, 400) |
| PUT | /api/tasks/:id | Update a task (200, 400, 404) |
| DELETE | /api/tasks/:id | Delete a task (204, 404) |

## Decisions
- **bcryptjs:** a pure JavaScript bcrypt, so there is nothing to compile on the host.
- **Login cookie:** a signed token in an `httpOnly`, `sameSite=lax` cookie (`secure` in production). The page's JavaScript cannot read it.
- **Same error for wrong email or wrong password:** so the login form does not reveal which accounts exist.
- **Rate limit:** 30 sign-in or sign-up attempts per 15 minutes per IP.
- **Validation in two places:** the API checks every field, and the database has `CHECK` constraints and foreign keys.
- **Safe rendering and SQL:** the frontend uses `textContent`, and all queries use bound parameters.
