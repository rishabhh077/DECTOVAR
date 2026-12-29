# DECTOVAR demo: ten steps, about five minutes

Everything here uses **simulated** traffic. No packets are sent, and every screen says "Simulation".

**Before you start:** set up both apps as described in the [README](../README.md#quick-start), with `DEMO_MODE=true` and
`seed-demo` done, and open <http://127.0.0.1:3000>.

| # | Do this | What to point out |
|---|---|---|
| 1 | Open the landing page | The product and its seven modules |
| 2 | Choose **Open the interactive demo**, then the same button on the sign-in page | You are now the demo analyst. That role can investigate, but cannot approve disruptive actions |
| 3 | Look at the **Command Centre** | The posture score is for one origin at a time, and its reasons are listed beside it |
| 4 | Go to **Live Threat Monitor**, keep **Multi-stage intrusion** and 20×, and choose **Start run** | One attacker scans a server, guesses a password, signs in, then sends data out. It takes about 21 seconds |
| 5 | Watch the alerts arrive | They appear without a reload, each stamped "Simulation" |
| 6 | Open **Successful SSH login … after brute force** | This is the critical one: the guessing worked |
| 7 | Read the **Evidence** panel | About 80 failed attempts against a threshold of 10, then a login seconds later |
| 8 | Read **Severity and risk** and **Recommendations** | The risk score is a sum you can check. Disruptive advice is marked as needing admin approval |
| 9 | Follow the link in the **Incident** panel. Use **Change status** to pick "Investigating", then add a note | Six alerts became one incident, with the reason they belong together and a timeline of the attack |
| 10 | Choose **Create report**, then **Download PDF** | The report is a snapshot. It includes your note and says the data is simulated |

**To show the approval step** (three more minutes, needs an [admin account](../backend/README.md)):

1. As the demo analyst, open the incident, choose **Propose action** and tick **Disruptive**. There is no Approve button for you.
2. In a private window, sign in as the admin, open **Incident Response** and approve it. The dialog says DECTOVAR will not do it itself.
3. Back as the analyst, choose **To carry out**, then **Mark as carried out**. The history shows who asked and who approved.

An admin can't approve a disruptive action they proposed themselves. That needs a second admin.

**To show restraint as well as detection:** run **Baseline office traffic**. It is ordinary activity, and it raises no alerts.

**To clean up:** on the Live Threat Monitor, delete the run under "Recent runs". That removes its events, alerts and
incident. The report stays, because it is a snapshot.

## Questions people ask

**Is this real detection?** Yes. The simulation only makes the traffic. It goes through the same intake, rules and scoring
as traffic from a sensor, and nothing in the engine knows which alerts to expect.

**Does it block attacks?** No, on purpose. It recommends actions, asks for approval and records what people did.

**How accurate is it?** On synthetic traffic it found 30 of 30 attacks, with 3 false alarms in 46 harmless cases. The README
explains why real networks are harder and lists what the rules miss.

**Does it use a language model?** No. Summaries are filled in from the stored evidence and labelled as generated from a template.
