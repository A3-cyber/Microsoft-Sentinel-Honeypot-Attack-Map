<h1>Microsoft Sentinel Honeypot & Attack Map</h1>

<h2>Objective</h2>
Create a honeypot in the cloud, intentionally expose it to the public internet, capture failed login attempts, forward logs to a central repository, integrate with a SIEM (Microsoft Sentinel), and visualize live attack data.

<h2>Skills Gained</h2>

- Cloud infrastructure setup (Azure)  
- Honeypot deployment & exposure techniques  
- Log forwarding & centralized monitoring  
- SIEM integration with Microsoft Sentinel  
- Writing **KQL queries** for threat hunting  
- Building attack maps with live security data  

<h2>Lab Walkthrough</h2>

<h3>Part 1 – Set Up Azure Environment</h3>

- Sign up for [Azure Free Account](https://azure.microsoft.com/en-us/pricing/purchase-options/azure-account)  
- Log in at [Azure Portal](https://portal.azure.com)  
- Create **Resource Group**: `SOC-LAB-RG` (Region: East US)
<p align="center">
Resource Group: <br/>
<img src="https://i.imgur.com/9sQqr8U.png" height="80%" width="80%" alt="resource group"/>
<br />
</p>  

<h3>Part 2 – Deploy the Honeypot VM</h3>

- Create **Virtual Network**: `Vnet-SOC-Lab`  
  - Subnet: `10.0.0.0/24`  
- Deploy **Windows VM**:  
  - Name: `SEC-CORP-NET-EAST-1`  
  - Username: `soclab`  
  - Password: `2025@SOC-LAB`  
  - Attach to `Vnet-SOC-Lab`  
- Configure **Network Security Group (NSG)**:  
  - Rule: `DANGER_AllowAnyCustomAnyInbound`  
  - Port/Protocol: Any  
  - Source/Destination: Any  
  ⚠️ This leaves the VM fully exposed (for honeypot purposes).  
- RDP into VM and **disable Windows Firewall** (`wf.msc → Properties → Off`)  

<p align="center">
VM Deployment: <br/>
<img src="https://i.imgur.com/4vOqEH0.png" height="80%" width="80%" alt="VM deployment"/>
<br />
</p>

<p align="center">
Resource Group After: <br/>
<img src="https://i.imgur.com/pTMvbgi.png" height="80%" width="80%" alt="Resource Group"/>
<br />
</p>

<h3>Part 3 – Generate Initial Logs</h3>

- Simulate **failed logins** (3 wrong attempts, then successful login)  
- Open **Event Viewer → Security Logs**  
- Confirm **Event ID 4625** (Failed Logon Attempts)  

<p align="center">
<img src="https://i.imgur.com/2obzXIK.png" width="70%" alt="Failed Login Event"/>
</p>

<h3>Part 4 – Centralize Logs in Azure</h3>

- Create **Log Analytics Workspace (LAW)** → `SOC-LAB-LAW`  
- Deploy **Microsoft Sentinel Instance** and attach to LAW  
- Configure **Data Collection Rules (DCR)** via Azure Monitor Agent (AMA)  
- Connect VM → LAW → Sentinel pipeline  

<p align="center">
<img src="https://i.imgur.com/J5couz3.png" width="70%" alt="Log Forwarding Pipeline"/>
</p>

<h3>Part 5 – Collect & Query Logs</h3>

Use **KQL** in Sentinel to query failed logins:  

<p>```kql
SecurityEvent
| where EventID == 4625
| summarize FailedLogins = count() by IpAddress, Account, TimeGenerated
</p>

	•	Wait 1–2 hours (even 24): Internet attackers will attempt brute-force RDP logins
	•	Failed logins will appear from global IP addresses

<p align="center">
<img src="https://i.imgur.com/CmyplSw.png" width="70%" alt="KQL Query Results"/>
</p>
<p align="center">
See the increase of attack one right below after around 9-12 hrs from 25-15000+ : <br/>
<img src="https://i.imgur.com/YKRMfAv.png" height="80%" width="80%" alt="VM deployment"/>
<br />
</p>

<h3>Part 6 – Build Attack Map in Sentinel</h3>


	•	Go to Sentinel → Workbooks → Threat Intelligence
	•	Create new workbook → Insert Query element
	•	Example Query for Attack Map:

SecurityEvent
| where EventID == 4625
| extend SourceIP = tostring(IpAddress)
| summarize Attempts = count() by SourceIP
| join kind=leftouter (
    externaldata(IP: string, Country: string) 
    [@"https://geolocation-database.com/api"]
) on $left.SourceIP == $right.IP

	•	Display results on world map visualization

<p align="center">
<img src="https://i.imgur.com/OddtiZe.png" width="80%" alt="Sentinel Attack Map"/>
</p>
<p align="center">
Sentinel Attack Map Visual after 1-2 hrs: <br/>
<img src="https://i.imgur.com/BzdamuO.png" height="80%" width="80%" alt="Sentinel Attack Map"/>
<br />
</p> 
<p align="center">
Sentinel Attack Map Visual after 9-12 hrs: <br/>
<img src="https://i.imgur.com/7Z5erv2.png" height="80%" width="80%" alt="Sentinel Attack Map"/>
<br />
</p> 
<p align="center">
Sentinel Attack Map after 9-12 hrs: <br/>
<img src="https://i.imgur.com/uBbEaa7.png" height="80%" width="80%" alt="Sentinel Attack Map"/>
<br />
</p> 



<h2>Final Architecture Overview</h2>


	•	Resource Group: SOC-LAB-RG
	•	VNet: Vnet-SOC-Lab
	•	VM (Honeypot): SEC-CORP-NET-EAST-1
	•	NSG: Wide open (intentionally)
	•	Log Analytics Workspace: Central log repository
	•	Microsoft Sentinel: SIEM for log queries & dashboards
	•	Attack Map: Real-time brute-force login sources

<p align="center">
SOC Lab Architecture: <br/>
<img src="https://i.imgur.com/btEQmDX.png" height="80%" width="80%" alt="resource group SOC Lab Architecture"/>
<br />
</p> 


Outcome: You now have a functioning cloud-based SOC lab with a honeypot VM, centralized log collection, SIEM integration, and live adversary attack visualization.

<h2>Summary</h2>


Home SOC & Honeypot Lab (Azure Cloud)
-  Deployed a honeypot VM in Microsoft Azure and intentionally exposed it to attract live cyberattacks
-  Configured Log Analytics Workspace and integrated with Microsoft Sentinel (SIEM) for real-time log monitoring
-  Implemented Windows Security Event forwarding, developed custom KQL queries, and built attack maps to visualize brute-force attempts
-  Gained hands-on experience in cloud networking, firewall/NSG rules, log collection pipelines, SIEM workflows, and threat intelligence enrichment

---
