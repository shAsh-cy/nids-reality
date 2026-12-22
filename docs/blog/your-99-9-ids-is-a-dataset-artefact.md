# Your 99.9% IDS is a dataset artefact

Many intrusion detection projects end with the same sentence: the model reaches 99.9%. I wanted to know what that number means for someone who has to run the detector. So I rebuilt a well-known experiment from the raw network packets and then made the test harder, one step at a time.

The short version: XGBoost trained on CIC-IDS2017 finds 99.9% of attacks at 0.1% false positives on a random split. That falls to 29.9% on average when one attack family is hidden from training, 3.4% on the other public dataset and 0.4% on our own lab traffic. It stays at 94.4% on later days of the same dataset, whose new attacks are mostly DDoS. The same test on CSE-CIC-IDS2018, where the later attacks are also mostly DDoS, gives only 2.6%. Correcting the data did not lower the random-split score (99.4% with the published files, 99.9% after correction).

## What the usual number measures

A flow is a summary of one network conversation: how long it lasted, how many packets went each way, how large they were. Flow-based detectors learn to tell attack flows from normal ones.

The usual test takes one public dataset, shuffles all flows and hides a part of them. This sounds fair. But an attack tool produces thousands of almost identical flows. After shuffling, the hidden part is full of close copies of the training part. The model can pass by recognising the recording. A high score is not always wrong, but this test cannot show whether it holds anywhere else.

The labels are a second problem. Researchers at KU Leuven examined CIC-IDS2017, one of the most used datasets. They [reconstructed or relabelled more than 20 percent of its traffic traces](https://intrusion-detection.distrinet-research.be/WTMC2021/index.html). A [later study](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) found further undocumented errors there and in its 2018 successor. Better labels do not automatically mean lower scores, so I treat wrong data and easy tests as two separate problems.

I used their corrected labelling rules, but built the flows myself with a tool called NFStream. That is where the interesting part began. Three bugs changed my data, and none of them produced an error message.

## Bug 1: twelve connections in one flow

DoS Hulk floods a web server with requests. My first extraction found far fewer Hulk flows than the researchers had published.

The attack tool opens connections so quickly that it soon uses the same port numbers again. NFStream does not close a flow when a TCP connection ends. It waits until the flow has been quiet for a while. I had set that wait to 120 seconds, so about twelve separate connections were glued into one long flow.

With 60 seconds, the 2017 count came close to the published one. The 2018 traffic still has the problem, because there the tool reuses ports within seconds. I list it as a known limit.

In the end I had 158,026 Hulk flows, against 158,468 in the authors' corrected release.

## Bug 2: packets with length zero

Modern network cards split large packets on behalf of the operating system. If you record traffic on such a machine, you can capture a packet before its length has been filled in. The header then says that the packet is zero bytes long.

NFStream drops these packets without a warning. The flows still look valid. They are only missing some of their largest packets. I now restore the length from the size of the recorded frame before the flows are built.

## Bug 3: attacks seen from the wrong side

My labelling rules said, in effect: if the attacker talks to the victim in this time window, it is an attack. NFStream takes the sender of the first packet it sees as the source. Sometimes that is the server. The attack then appears as "victim talks to attacker", no rule matches, and the flow is labelled benign.

This one is unpleasant because it teaches the model that attack traffic is normal. The rules now match in both directions.

I found these bugs by comparing counts, both with the published flows and with the packets in the captures, and by looking at single flows. A good model score would not have revealed them.

## Making the test harder

With these bugs handled, I asked harder questions:

- **An attack family it has never seen.** I removed one family from training and tested on it.
- **Another network.** I trained on the 2017 data and tested on the 2018 data, and the other way round. Both are test networks from related projects, not company networks.
- **My own traffic.** I recorded a small isolated lab with scripted users and attacks.

At 0.1% false positives, XGBoost finds under 5% of the attacks in 9 of 13 hidden-family tests. It does better on DDoS in CSE-CIC-IDS2018 (99.9%), DDoS in CIC-IDS2017 (99.9%), DoS in CIC-IDS2017 (58.3%), port scan in CIC-IDS2017 (20.0%). DoS and DDoS are related, and hiding one leaves the other in training. This may help, but it is not a full explanation: DoS in CSE-CIC-IDS2018 is found only 3.0% of the time although DDoS stays in training, and the DoS result in CIC-IDS2017 varies widely between seeds (± 30.9 points).

At 0.1% false positives, the best average result across datasets is 3.4% (XGBoost, trained on CIC-IDS2017, ± 3.4 points between seeds).

On average over seeds, no model finds more than 2.7% of the lab attacks at 0.1% false positives. About 99% of these attack flows are HTTP floods, Slowloris or web probes. Only 21 port scan and 29 password guessing flows remain after deduplication, so the number says little about those two. The random forest still ranks lab attacks well above benign flows overall (ROC AUC up to 0.91), but not at so few false alarms. The lab is small and scripted, so this does not show how the models would do in a company.

## The threshold is part of the test

A detector gives each flow a score, and somebody has to decide where the alarm starts. It is common to read that point off the test data. In real use you have to choose it before the traffic arrives.

I allowed one false alarm per thousand benign flows, set the threshold on validation data and then left it alone. Even that budget is generous: a network with a million benign flows a day would get a thousand false alarms a day.

With a threshold carried over from validation data, the false-positive rate in the other dataset was 0.2% to 9.6% instead of the planned 0.1%. The worst case was the decision tree trained on CSE-CIC-IDS2018: 9.6%, 96 times the plan, while it found 47.0% of the attacks.

## And a language model?

I also gave a small local language model the same task, next to tree models that saw the same values. The trees had been trained on thousands of flows, the language model saw only a few examples. It was a small pilot with one model and one prompt.

With examples from CIC-IDS2017 and tests on CSE-CIC-IDS2018, the language model's ROC AUC was 0.65, against 0.846 for XGBoost on the same 14 values. With examples from CSE-CIC-IDS2018 and tests on CIC-IDS2017, its ROC AUC was 0.71, against 0.995 for XGBoost on the same 14 values. The language model ranked flows better in 1 of 8 comparisons with trees (decision_tree (all features)). It needed about 5 seconds and 878 tokens per flow on a laptop CPU that was also doing other work. XGBoost was roughly 20,000 times faster. This is one model, one prompt, one seed and 58 test flows per split, half of them attacks, so it is an indication and not comparable with the main tables.

## What I take from this

A high score on a random split shows that a model can recognise a recording. Better labels did not change that. What changed the result was the test: the artefact is the random split of one dataset. Before I trust a detector now, I ask three things: which attacks were missing from training, which network it was tested on, and how the alarm threshold was chosen.

My own study has limits too. Both public datasets are synthetic. My lab is one short recording. Near-copies of flows remain even after I removed the exact ones.

If you evaluate a detector, or someone wants to sell you one, I would ask four questions:

1. Was it tested on a network that it was not trained on?
2. Was it tested on an attack family that it had not seen?
3. When was the threshold chosen, and how many false alarms followed?
4. Did anyone compare the flows and labels with the raw packets?

A score of 99.9% alone answers none of them.
