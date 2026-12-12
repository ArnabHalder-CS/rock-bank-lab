# Lab Usage Guide

## Student Workflow

1. Start the lab (`python run_lab.py`) and open the **Academy** at `http://127.0.0.1:5001`.
2. Register a new student account at `/register` (optionally entering cohort code `ROCK2026`), or sign in with `student.demo` / `Student@2026!`.
3. From **Dashboard**, review your progress across the 5 security categories and open **Labs (20)**.
4. Select any objective (recommended order: **Beginner** -> **Intermediate** -> **Advanced**):
   - Read *What It Means*, *Why It Happens*, *How to Identify It*, and *Lab Instructions*.
   - Click **Open ROCK Bank Target** (`http://127.0.0.1:5000`) and investigate the target feature.
   - Reveal progressive hints if stuck.
   - Once you trigger the vulnerability and capture `FLAG{...}`, paste it into **Submit Evidence Flag** to earn points.
5. Note on single-use bank state:
   - Objective #4 (`/onboard/a91f7e2c`) consumes its onboarding token after one registration.
   - Objective #15 (`/redeem-cashback`) can only be raced once per customer account (you can register another bank customer or run `python run_lab.py --reset-bank`).
6. Complete all active labs to unlock your verifiable **Completion Certificate** at `/certificate`.

## Instructor Workflow

1. Navigate to `http://127.0.0.1:5001/instructor/login` and sign in (`instructor` / `Instructor@2026!`).
2. **Manage Cohorts (`/instructor/cohorts`):** Create batch codes (e.g. `FALL26`) for students to use during registration.
3. **Monitor Progress (`/instructor` & `/instructor/students`):** Filter by cohort, view completion rates across all 20 objectives, inspect individual student submission/hint logs, or enable/disable student accounts.
4. **Control Lab Availability (`/instructor/labs`):** Pause or re-enable individual labs during timed exams or phased modules.
5. **View Answer Key (`/instructor/solutions`):** Access step-by-step walkthroughs and canonical flags (strictly inaccessible to students).
6. **Export Reports (`/instructor/reports/export.csv`):** Download full cohort scorecards as CSV.
7. **Reset Progress:** Reset a single student, cohort, or all students without deleting accounts or historical audit records.
