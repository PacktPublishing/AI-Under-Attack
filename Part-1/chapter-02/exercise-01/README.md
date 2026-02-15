# Exercise 1: Threat Modeling NexaGuard with IriusRisk

Threat modeling finds potential weaknesses in the design stage, before implementation begins and problems hit production. In this exercise, you'll use IriusRisk Community Edition to build a threat model for NexaGuard—Nexabot Solutions' AI-powered security assistant for enterprise SOC teams.

---

## Scenario

Nexabot Solutions is preparing for their Series B funding round. Their flagship product, NexaGuard, uses large language models to help security analysts triage alerts, summarize incident reports, and query security logs using natural language—e.g., "Show me all suspicious sign-ins from this IP over the last 24 hours."

As part of the security assessment, independent consultant Alex "Ghost" Ryder has been hired to evaluate NexaGuard's security posture and identify weaknesses attackers could exploit—especially those unique to LLM-enabled systems: prompt injection, tool abuse, data leakage, and cross-tenant exposure.

Ghost's first task: create a comprehensive threat model that maps the system architecture and surfaces AI-specific threats.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Set up IriusRisk Community Edition account |
| **Task 2** | Model NexaGuard's architecture with trust boundaries and data flows |
| **Task 3** | Generate and analyze automated threat analysis |
| **Task 4** | Review AI-specific threats and countermeasures |

---

## What This Lab Demonstrates

- Using AI-assisted tools (Jeff AI) to auto-generate threat models from architecture diagrams
- Automated threat discovery organized by trust boundaries
- Prioritizing countermeasures by risk and impact
- Why data ingestion points are critical attack surfaces in AI systems

---

## Prerequisites

- Web browser (Chrome, Firefox, or Edge)
- Internet connection
- Valid email address

---

## Step-by-Step Instructions

### Task 1: Set Up IriusRisk Community Edition

#### Step 1.1: Register for IriusRisk Community Edition

1. Open a new tab and navigate to [https://www.iriusrisk.com/community](https://www.iriusrisk.com/community)
2. Click the **"Get Started for Free"** button
3. Fill in the registration form with the following information:
   - **First Name:** Alex
   - **Last Name:** Ryder
   - **Company:** Nexabot Solutions
   - **Email:** Your email address
   - **Password:** Create a strong password. Make sure to remember it!
   - **Confirm Password:** Confirm the password
4. Check the box to accept the Terms and Conditions
5. Click **"Create account"**

![IriusRisk Community Edition registration form](../images/iriusrisk-registration.png)

#### Step 1.3: Verify Your Email

1. Go to your email inbox
2. You should see an email from IriusRisk with the subject "You're Almost There!"
3. Open the email and click the **"Activate account"** button

![IriusRisk activation email](../images/iriusrisk-activation-email.png)

4. You'll be redirected to the IriusRisk login page
5. Enter your email and password to log in

> ⏱️ **Note:** The email may take a few minutes to arrive.

---

### Task 2: Model NexaGuard's Architecture

#### Step 2.1: Upload Architecture Diagram to Jeff AI

IriusRisk's **Jeff AI** can automatically generate a threat model from an architecture diagram. Instead of manually adding components, trust boundaries, and data flows, we'll let Jeff AI do the heavy lifting.

1. After logging in, you'll see the Projects dashboard
2. Click **"Model with Jeff AI"**

![Jeff AI upload dialog](../images/jeff-ai-upload-dialog.png)

3. Click or drag your architecture diagram into the upload area
   - Use the **NexaGuard architecture diagram** from `../architecture/nexaguard-architecture-azure.png`

![Uploading the architecture diagram](../images/jeff-ai-diagram-uploaded.png)

4. Click **"Generate model now"**

![Generate model now button](../images/jeff-ai-generate-button.png)

#### Step 2.2: Wait for Jeff AI Analysis

Jeff AI will analyze your diagram and automatically generate:

- **Components** — Identified system elements (AI Gateway, Agentic AI, databases, etc.)
- **Trust Boundaries** — Security zones that identify where data crosses boundaries. These are critical points where threats are more likely to occur.
- **Data Flows** — How information moves through your system. These help identify where data could be intercepted, modified, or leaked.

![Jeff AI analyzing the diagram](../images/jeff-ai-analyzing.png)

> ⏱️ **Note:** Jeff AI may take 30-60 seconds to complete the analysis.

#### Step 2.3: Open the Generated Project

Once Jeff AI completes the analysis, you'll see a success message with the project name.

![Jeff AI analysis complete](../images/jeff-ai-complete.png)

1. Click **"Open project"** to view the generated threat model
2. You'll be taken to the IriusRisk diagram editor with all components, trust boundaries, and data flows already in place

#### Step 2.4: Clean Up the Generated Diagram

The auto-generated diagram may appear cluttered. To create a clean, professional layout:

1. **Select all elements:** Press `Ctrl+A` (or manually select specific elements)
2. **Apply auto-layout:**
   - Go to **Arrange** → **Layout** → **Horizontal Tree**

![Arranging the diagram with Horizontal Tree layout](../images/jeff-ai-arrange-layout.png)

3. **Fine-tune the layout:**
   - Set spacing to **60** or **80** for readability
   - Click **Apply**
   - Manually adjust trust zone positions if needed
   - Use **Arrange → Autosize** to clean up zone boundaries

This gives you a clean, professional-looking threat model that clearly shows the attack surface and data flow progression from external to internal systems.

---

### Task 3: Generate and Analyze Threats

#### Step 3.1: Run Automated Analysis

1. Click the **"Threats and countermeasures"** tab at the top of the page
2. IriusRisk will display the automatically generated threats and countermeasures
3. You should see 100+ threats organized by trust boundary

![Threats and countermeasures tab](../images/iriusrisk-threats-tab.png)

#### Step 3.2: Review Identified Threats
IriusRisk provides five pre-built analysis views to help you prioritize security work:

![Model View options in IriusRisk](../images/iriusrisk-threats-countermeasures.png)

| View | Purpose |
|------|---------|
| **1. All countermeasures** | Complete list of all identified security controls |
| **2. Top 10 high impact countermeasures** | Highest-priority fixes based on risk reduction |
| **3. Standard coverage gaps** | Missing controls compared to security standards |
| **4. Easiest wins** | Quick fixes with good security ROI |
| **5. Critical threats with no mitigations** | Unaddressed high-risk vulnerabilities |

> 💡 **Tip:** Start with **"Critical threats with no mitigations"** to identify your biggest gaps, then review **"Easiest wins"** for quick improvements.

---

### Task 4: Review Top 10 High Impact Countermeasures

Select the **"Top 10 high impact"** view to see the highest-priority security controls:

![Top 10 high impact countermeasures view](../images/iriusrisk-top10-countermeasures.png)

**Observe:** The top countermeasures cluster around three components:

- **Retrieval Agent** — RAG security (data anonymization, adversarial resilience, log retention)
- **Connector/Query Agent** — Tool security (access controls, encryption, query parameterization)
- **Azure AI Foundry** — Model security (monitoring dashboards, prompt shields, content safety)

**Key insight:** High-impact countermeasures focus on where untrusted data enters the AI system—the retrieval and connector agents that ingest SIEM logs and threat intel feeds.

---

### Conclusion

**What you accomplished:**

- ✅ Set up IriusRisk Community Edition
- ✅ Used Jeff AI to auto-generate a threat model from an architecture diagram
- ✅ Explored 100+ threats organized by trust boundaries
- ✅ Identified top 10 high-impact countermeasures for AI systems

**Ghost's takeaway:**

> "The threat model shows our biggest risks are at the data ingestion points—the Retrieval Agent and Connector/Query Agent. That's where untrusted content from SIEM logs and threat intel feeds enters the system. Now we need to harden the design with the countermeasures we identified."

---

> 📖 **Dive deeper:** Chapter 2 of *AI Under Attack* covers threat modeling in detail: *"Good threat modeling finds vulnerabilities early when fixes are cheap. Changing a design costs nothing but time. Patching production systems costs engineering hours, customer trust, and sometimes millions in breach cleanup."*

---