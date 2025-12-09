# SOAR-EDR-Automation-Project
This project showcases the creation of an automated SOAR workflow using LimaCharlie as the EDR, Tines as the SOAR engine, and Slack/Email for real-time notifications. When LimaCharlie detects suspicious activity, Tines automatically triggers a playbook that alerts the user and requests a response. Based on the user’s decision, the system can isolate the compromised endpoint with a single click. This setup simulates a real-world incident response process, demonstrating how detection, alerting, and remediation can be seamlessly automated.

# Phase 1: Project Overview
In this hands-on lab, we simulate a compromised Windows machine and build an automated workflow to respond to the attack.
### Tools Used:

- **LimaCharlie (EDR)** → Detects malicious activity and provides endpoint control (https://app.limacharlie.io/)
- **Tines (SOAR)** → Automates detection alerts, user prompts, and response (https://login.tines.com/)
- **Slack** → Sends real-time security notifications (https://app.slack.com/)
- **Email** → Sends alert summaries to the SOC (https://mail.google.com/)
- **Draw.io** → Used to design workflow diagrams (https://app.diagrams.net/)

### Core Objective:

**Build a SOAR playbook that:**

- Receives alerts from LimaCharlie
- Sends notifications via Slack & Email
- Prompts a user in real-time for decision-making
- Automatically isolates an endpoint upon approval
- Confirms isolation status back to Slack

#  Phase 2: Project Architecture

  <img width="1400" height="752" alt="high ach" src="https://github.com/user-attachments/assets/75a3388b-2b1b-4fde-8485-4ac9288bca3a" />

  ### Workflow Summary:
  
- LimaCharlie detects suspicious activity
- Tines receives alert via webhook
    - Tines sends:
    - Slack alert
  
- Email notification
- Tines asks the user:
  
  → “Do you want to isolate the machine?”
  
If Yes:
  - Tines calls LimaCharlie API → Isolate
  - Slack receives isolation confirmation
  
If No:
 - Slack receives “Device not isolated” message

# Phase 3: Step-by-Step Implementation 

## Step 1 — Deploy LimaCharlie EDR Agent

**LimaCharlie** is a cloud-based security operations (SecOps) platform that lets you collect, analyze, and respond to security data from endpoints, cloud, and other sources in one place. It provides building blocks like EDR, log ingestion, detection rules, and automation so you can design your own security stack instead of relying on a fixed, black-box product.

- **Log in to LimaCharlie**
<img width="1481" height="663" alt="login1" src="https://github.com/user-attachments/assets/3ad367a6-349c-41bd-9924-2e2d69ba9ff2" />

- **Create an Organization** `Name: eg-VK-SOAR-EDR, Region: India`
  
![org](https://github.com/user-attachments/assets/54897ce3-ae2c-46d5-bd93-a75b2331a09f)

- **LimaCharlie Dashboard** -> Click on the Organization and go to `Limacharlie` dashboard to deploy `Sensor`

  <img width="1861" height="835" alt="lima dashboard" src="https://github.com/user-attachments/assets/79bcfdae-1c0b-4b46-ae54-ba009c8e4970" />

- **Generate a new Installation Key** -> From dashboard go to `Sensors-> Installation Key -> Create Installation Key`

  ![instal key](https://github.com/user-attachments/assets/511176b1-a612-49d2-a20b-0462f43588d9)

  <img width="1920" height="490" alt="instakey1" src="https://github.com/user-attachments/assets/9fb56ad7-c388-481f-8c30-0caec9365b0f" />

- **Download the Windows sensor** -> scrolldown on the `Installation Key` page under `Sensor Downloads -> EDR` download windows sensor according to your systems configuration

  ![sensor](https://github.com/user-attachments/assets/97a607b1-624b-425f-ad5b-799359fafc4b)

- **Install using PowerShell (Run as Administrator)**-> First copy the `Sensor Key` under from your `Installation Key` in your `LimaCharlie` and got to the directory where you downloaded the sensor in your `PowerShell` and execute the following command given below.
  ```
  .\<Downloaded File> -i <Your Sensor Key>
  ```

![sensor key](https://github.com/user-attachments/assets/e78e6bb2-56ba-4a95-9917-c6054687c308)

## Step 2 — Validate Sensor & Run LaZagne

- **Sensor Deployed** -> go to your `LimaCharlie` under `Sensors-> Sensor List` you will find your machine has benn connected to limacharlie

<img width="1920" height="651" alt="sensor on" src="https://github.com/user-attachments/assets/44e1eca1-1f7c-4249-85ac-3612dc420825" />

- **Download and Execute LaZagne** -> It is a credential dumper tool that attempts to extract saved passwords and credentials, simulating a suspicious activity that the sensor can detect and alert on. You can download the `LaZagne` by visiting the following link:[Download Link](https://github.com/AlessandroZ/LaZagne/releases/tag/v2.4.7) , but make sure to trun of the `Windoes Security -> Real-time Protection` and then execute it in your `PowerShell`.

  <img width="1083" height="647" alt="lazagne" src="https://github.com/user-attachments/assets/f72a85d6-b008-4004-8f75-d3f4fc56c992" />

- **Verifying Alerts in Your LimaCharlie** -> To check for the alerts genrtaed after downloading the `LaZagen` got you `LimaCharlie-> -> Sensors-> Sensors List-> <Select Server> -> Timeline` and search for `LaZagne` and you will find the alerts genrated by LaZagne.
 
![new hsdh](https://github.com/user-attachments/assets/94ff6706-9562-45ee-9e5b-8a52f1696390)


## Step 3 — Create Detection & Response Rule

- Go to `LimaCharlie -> Automation -> D&R Rules -> Add New Rule`

  <img width="1920" height="559" alt="D R " src="https://github.com/user-attachments/assets/f2b6ac5d-eca2-48ea-a977-61f01c8b18dd" />
  
- Now add the below listed rule into the add rule section just change the `Hash` value from the `New Process` created in the `Timelinesection` as shown in the screenshot 

```
events:
  - NEW_PROCESS
  - EXISTING_PROCESS
op: and
rules:
  - op: is windows
  - op: or
    rules:
    - case sensitive: false
      op: ends with
      path: event/FILE_PATH
      value: LaZagne.exe
    - case sensitive: false
      op: contains
      path: event/COMMAND_LINE
      value: LaZagne
    - case sensitive: false
      op: is
      path: event/HASH
      value: '3cc5ee93a9ba1fc57389705283b760c8bd61f35e9398bbfa3210e2becf6d4b05'
  
- action: report
  metadata:
    author: VKEDR
    description: TEST - Detects Lazagne Usage
    falsepositives:
    - ToTheMoon
    level: high
    tags:
    - attack.credential_access
  name: VKEDR - HackTool - Lazagne
```



- In the above rule you just have to change the `Hash Value` that you will get from the `Timeline` section in your `LimaCharlie` and change the `Auther` name as per your project as showen in the screenshots.

   <img width="1920" height="917" alt="Screenshot (219)" src="https://github.com/user-attachments/assets/b162a0f1-0e1b-4667-928e-891de2a426e7" />


   <img width="1817" height="866" alt="Screenshot (256)" src="https://github.com/user-attachments/assets/b55c8a68-d732-4598-8e5f-2fcd5f5237ed" />

  - **Testing the Rule** -> to test the if the rule is deployed properly scroll down to `Target Event` and now open `LimaCharlie` in another tab and go to `Timeline` and copy the evnt of `New Process` created by `LaZagne` and paste it under the `Target Event` and click on to `Test Event` and you will see that all the rules has been executed properlly if not check the rule.

    <img width="1920" height="1080" alt="Screenshot (222)" src="https://github.com/user-attachments/assets/83b5864a-dc35-406c-bd3a-41b09f5f3745" />

    <img width="1920" height="917" alt="Screenshot (223)" src="https://github.com/user-attachments/assets/6539ad69-b6cd-48a4-a061-8f0e4378be85" />

- **Check For Detections** -> now go to the `Detections` inside of your `Organization` that you created and now go to `PowerShell` and run `LaZagne` and comeback to your `Detection` and referesh it and you will fined that your `LimCharlie` has started getting detections from your server.

  <img width="1875" height="933" alt="Screenshot (224)" src="https://github.com/user-attachments/assets/82c8926d-56a6-4477-9206-68089843d9ae" />


## Step 4 — Building Tines Automation Workflow

**Tines** is a no-code automation platform (SOAR) that lets security teams build workflows to connect tools, automate alerts, and speed up incident response without coding.​This Tines workflow pulls LimaCharlie detections via webhook, sends Slack/email alerts, prompts for isolation approval, then uses HTTP requests to isolate the sensor and check status.

- **Tines Workflow Components**
- **Webhook** → Retrieves detections from LimaCharlie
- **Slack Action** → Sends alert
- **Email Action** → Sends summary
- **User Prompt** → Asks isolation question
- **HTTP Request** → Isolate sensor (LC API)
- **HTTP Request** → Check isolation status


### Workflow Chart: 

<img width="1760" height="1972" alt="VK-SOAR-EDR-Project-storyboard" src="https://github.com/user-attachments/assets/087907f7-85e6-4154-b813-9c39a9dcc585" />



### Setting Up Tiens:

- Create account on `Tines` using the following link: **https://login.tines.com/** and create your first story.

<img width="1481" height="407" alt="story1" src="https://github.com/user-attachments/assets/f71a6d0b-aaa5-4ec8-806c-d3598baf040a" />

### Setting Up Webhook:
- Go to your `Tines` and select your `Story` and land on to your story dashboard and clear the dashboard by deleting present services. Now drag `Webhook` from the side pannel give a `Name` and `Description` to your webhook and copy the `URL` of the `Webhook`.

<img width="1920" height="829" alt="webhook" src="https://github.com/user-attachments/assets/85549b7f-dea0-4074-8ed5-ae5563d35996" />

- Now go to your `LimaCharlie` and select `<Your Organization> -> Outputs-> Add Outputs -> Destination -> Tines` and paste the `URL` under `Destination Host` and give a `Name` to your `Output` and `Save Output`. Now to see the outputs you have to Rerun the `LaZangne` in your `PoweShell` and then comeback and refressh the page and you will start reciving the `Outputs`. You will aslo find that alert in your `Tines` under `Event` under `Webhook` section.

<img width="1516" height="784" alt="Screenshot (228)" src="https://github.com/user-attachments/assets/62563416-08b0-4080-9fd4-7e165cbbd8aa" />

![event webhook](https://github.com/user-attachments/assets/80828f31-a7d4-42c0-9192-b22309a7973c)

### Setting Up Slack:
- Now create account on `[Slack](https://app.slack.com/)` and create a new channel in that named `Alert`. Now to connect `Tines` with `Slack` go to `Slack-> More> <Select Tools> -> Apps -> Install Tines -> Add To Slack`.

<img width="1568" height="855" alt="add to slack" src="https://github.com/user-attachments/assets/4071d6a1-d945-4676-8ce5-1864a97d8dd7" />

<img width="1920" height="909" alt="Apps" src="https://github.com/user-attachments/assets/ac33ed31-3391-4c39-950a-56ab63d69555" />


- Now to Connect `Tines` go to `Tines Dashboard` and select `Credentials -> <Add New Credentials> -> <Select Slack> -> <Select"Use Tine's app for Slack">`.
  
<img width="1920" height="577" alt="credentials" src="https://github.com/user-attachments/assets/c8ba4d9c-8d91-497c-b376-d266eea513fe" />

- Now go back to your `Story` and pull out `Slack` on the dashboard and `Select Action for "Send a message"` and add a `Description` and Channel Id:`You will have to add the channel id of the 'Alert' channel that you have created on Slack.` Right click on the Channel and go to `Channel Details` and you will find the `Channel Id` copy that and paste it into your Tines. And select the credential and connect the `Webhook` to `Slack` and click on to `Test` to see the respoce.
  
<img width="1920" height="910" alt="adding slack" src="https://github.com/user-attachments/assets/9f83c08e-296a-496d-bba8-7966ddab0d07" />

<img width="1442" height="842" alt="channelid" src="https://github.com/user-attachments/assets/99748f3d-eddd-4258-9626-dd0b11d896af" />

<img width="1795" height="679" alt="message recived slack" src="https://github.com/user-attachments/assets/4a3143e7-cde9-439d-89b9-f8ab4fc387d6" />

### Setting Up Email: 
- Same way darag `Send a Email` tab on the dashboard and entre the `Reciving Email` and `Description` and connect with `Webhook` and click on test to recive the test email.

<img width="1920" height="904" alt="email test" src="https://github.com/user-attachments/assets/877677de-0fe2-46f4-80ce-b9ed97efe114" />

<img width="1920" height="618" alt="test mail" src="https://github.com/user-attachments/assets/8113d2ca-d96b-4265-ad31-c284f010eb73" />

### Setting Up User Prompt:

- To set up `User Prompt` go to `Tools` and dreag `Page` and add all the details and link it to `Webhook`. Also click on to `Edit Page` to add `Heading` and `Buttons` for `Isolation`. 
- In the content we will add the `Events` like ` Title | Time | Computer | Source IP | Username | File Path | Command Line | Sensor ID | Detection Link` to get a proper detail alerts as given below.
- You can copy these events from the `Event` section of `Webhook`.
- Do add the same description in your `Slack and Email` section to recive a proper alerts

![prompt](https://github.com/user-attachments/assets/0c762235-0d09-4085-8f5c-4068b78572f1)


```
## This is just for info don't copy because your events will be different from mine 

<br>Title: <<retrieve_detections.body.cat>>
<br>Time: <<retrieve_detections.body.gen_time>>
<br>Computer: <<retrieve_detections.body.routing.hostname>>
<br>Source IP: <<retrieve_detections.body.routing.int_ip>>
<br>Username: <<retrieve_detections.body.detect.event.USER_NAME>>
<br>File Path: <<retrieve_detections.body.detect.event.FILE_PATH>>
<br>Command Line: <<retrieve_detections.body.detect.event.COMMAND_LINE>>
<br>Sensor ID: <<retrieve_detections.body.routing.sid>>

<br>Detection Link: <<retrieve_detections.body.link>>
```

<img width="1378" height="559" alt="prompt message" src="https://github.com/user-attachments/assets/d74798a4-f15a-4931-826d-ba43aadbde47" />

- Messages recived after adding the prompt in `Slack and Email`
  
  **Slack**
  <img width="1920" height="879" alt="slack prompt" src="https://github.com/user-attachments/assets/3dcbc71d-344a-41b0-a394-02e0c230ba97" />

  <img width="1920" height="689" alt="slack message" src="https://github.com/user-attachments/assets/fb579d5f-d712-40b3-a5a3-e9989526fbba" />

  **Email**

  <img width="1920" height="910" alt="email prompt" src="https://github.com/user-attachments/assets/5f0885d2-638e-45b0-b5ac-96e3f9143520" />

  <img width="1920" height="692" alt="email alert" src="https://github.com/user-attachments/assets/e84a1f4d-11b8-49f8-adcf-c1339d85d0db" />


  - Now we will add two `Triggers` one for `Yes` and other for `NO` . Clicking on `Yes: will isolate the computer` and clicking on `No: will not isolate and sends a mesage to slack`
 
  <img width="1920" height="894" alt="trigger2" src="https://github.com/user-attachments/assets/624e7e41-358b-418b-9e02-a0084ca20735" />


  <img width="1920" height="867" alt="trigger" src="https://github.com/user-attachments/assets/69669037-4b46-4a80-a265-949c1c4c2c30" />

 ### Setting Up HTTP Requests: 

 - Now to setup this go to `Templates` and drag `LimaCharlie` and search for and select `Isolate Sensor` and selct the `sid` Under URL correctely.

  
   
 - Now we have to create a `Credential` so go to the `Dashboard` and create a new credential and select `Text`. But before this go to your `LimaCharlie` and `Access Management -> Reset APi` and copy the `ORG JWT APT Key` and paste in the `Value` section of the credential that you are creating and add the credentials. And now you can select the credentials under `Authorization` on your story dashboard on clicking `HTTP Request` as showen in the screenshots.

 <img width="1841" height="662" alt="value" src="https://github.com/user-attachments/assets/73980a11-eaec-4c7d-a84d-523463a42cf7" />

 <img width="1081" height="770" alt="crd1" src="https://github.com/user-attachments/assets/150cdff1-a849-45ce-b1fa-67df1322af78" />

 <img width="1055" height="754" alt="crd2" src="https://github.com/user-attachments/assets/645f9719-1feb-4179-8c40-d1c37e9d9787" />

 <img width="1626" height="439" alt="lima cred" src="https://github.com/user-attachments/assets/f2d1a83e-1666-4ce7-8e45-a7ae97484f73" />

 - Now we will create an other `HTTP Request` to get the isolation message through slack, just copy paste the `HTTP Request` you created, with a small change just change the `Method` from `Post` to `Get` and connect with the `Slack` as showen.

  <img width="1836" height="872" alt="slacmessage" src="https://github.com/user-attachments/assets/e0c3dd8f-0456-4047-9d45-eb5ea168276c" />
  <img width="1920" height="907" alt="http2" src="https://github.com/user-attachments/assets/0c8fb095-64a5-4cde-8b91-01b2d74c0c5f" />


### Checking the Status:

- Now when you will run the event and will select `No` the automation will send a message to `Slack` that the `System is not Isolated`

  <img width="1920" height="669" alt="Not isolated" src="https://github.com/user-attachments/assets/f763d7f6-cf5c-4a47-8f47-94e3670f07e9" />

- And if you will select `Yes` the automation will send a message to Slack the `Your System has been Isolated`. You can also check that through pinging on your systems `PowerShell` will get a `General Failure` message and can also check on `Limacharlie` by selecting your sensor and you will see that your sensor has been isolated.

  <img width="1901" height="769" alt="isolated" src="https://github.com/user-attachments/assets/696dd0e1-168a-40ce-8e27-e7ab5051d82f" />

  <img width="896" height="707" alt="isolation status" src="https://github.com/user-attachments/assets/00ef9656-471b-4916-95cf-0386b87f687c" />

  <img width="1920" height="971" alt="lima isolated" src="https://github.com/user-attachments/assets/4892e975-fe02-4f91-8de2-7d166e295390" />


## What This Automation Teaches You

- Shows how a real-world SOC workflow operates from detection to response.
- Demonstrates automated threat detection using EDR telemetry and LimaCharlie detection rules.
- Uses SOAR (Tines) to drive decision-based responses and trigger API-driven endpoint isolation.
- Implements multi-channel alerting through Slack and Email for faster visibility.
- Teaches how EDR data is generated/processed and how to automate response actions via APIs.
- Illustrates how SOAR tools handle trigger-based workflows with human-in-the-loop approvals for interactive isolation decisions.


## Conclusion

This project replicates a full SOAR + EDR incident response cycle, where detection, alerting, decision-making, and remediation are fully automated. It demonstrates hands-on skills in automation engineering, incident handling, and integration of multiple security platforms.

## Reference

- You can follow this video tutorial for a detailed understading of this project: [Link](https://youtu.be/RR4tfMMkIPY?si=RXYGM9QlX4bRehKY)









  















