
Savings Calculator

https://github.com/jamieduk/Savings-Calc

<img width="814" height="516" alt="Screenshot From 2026-12-01 11-56-29" src="https://github.com/user-attachments/assets/849f558c-c762-4aa8-9087-79fc1ea34906" />
<img width="814" height="516" alt="Screenshot From 2026-12-01 11-55-39" src="https://github.com/user-attachments/assets/77f9df6f-3d55-4a06-b692-f89c754bdeeb" />

Default Password is 12345678    * Change This!

./start.sh


==============================================
  Savings Calculator  (Bash)
==============================================
  Target:  £190.00
  Monthly: £100.00
  Time:    00:00
----------------------------------------------
  1) Set target amount
  2) Set monthly savings amount
  3) Calculate time to target
  4) Add / change target time
  5) Change password
  6) Show current data
  0) Lock and exit
==============================================
Choose an option: 3

Target amount:        £190.00
Monthly savings:      £100.00

Exact time:           1.90 months
Rounded up:           2 months
Breakdown:            1 month and 28 days (days rounded up)
Monthly deposits:     2 (final payment £90.00)

Expected date:        29/01/2027 at 00:00
After final deposit:  01/02/2027 at 00:00
Press Enter to continue...



Updated both savings.py and savings.sh:
- Multi-goal support — each goal has its own name, target, monthly amount, target time and status.
- Per-goal countdown — main menu lists each goal with a [C1 countdown] shortcut; C1, C2, … starts it directly, or open a goal and choose 4) Start countdown.
- Full-screen dark countdown — centered rounded card, big block digits for days/hours/minutes/seconds, target date/time, target + monthly amounts, time-elapsed progress bar, live remaining time, Q to exit. Uses the alternate screen, 24-bit colour with 256-colour fallback, and a compact layout for narrow terminals.
- Goal menu also has change target/monthly/time, rename, and delete.
- Automatic migration — the old single-target JSON data is converted to the new multi-goal format on first load. I verified both versions against a copy of your existing £190 / £100 session; your real data.dat, password.txt and settings.json were left untouched.
- Both versions still share the same encrypted file format, password hash and default password (savings).
Run with ./start.sh, ./savings.sh or ./savings.py.







