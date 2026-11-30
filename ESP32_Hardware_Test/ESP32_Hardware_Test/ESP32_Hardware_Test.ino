
#include <Wire.h>
#include <LiquidCrystal_I2C.h>
#include <DHT.h>
#include <ESP32Servo.h>
#include <WiFi.h>
#include <HTTPClient.h>

// ================ PIN CONFIGURATION ================

#define SERVO_PIN 14
#define PIR_PIN 34
#define DHT_PIN 5

#define FLAME1_PIN 18
#define FLAME2_PIN 19

#define MQ2_PIN 23

#define BUZZER_PIN 4
#define RELAY_PIN 13

#define DHTTYPE DHT22

// ================ WIFI CONFIGURATION ================

const char* WIFI_SSID = "50 Ultra";
const char* WIFI_PASSWORD = "1998wol!";

const char* TELEMETRY_URL =
  "http://10.214.48.154:5000/api/telemetry";

const char* API_KEY =
  "nbzaPRTeqlxzjHCmgoNEVvbM5FMHlZ-Hq7nBjmGsBRRtz4ty4dXEfcAz_SPeuV8l";

// ================ TIMING ================

const unsigned long SENSOR_INTERVAL = 2000;
const unsigned long TELEMETRY_INTERVAL = 5000;

const unsigned long WIFI_CONNECT_TIMEOUT = 20000;
const unsigned long WIFI_RETRY_INTERVAL = 10000;

// ================ OBJECTS ================

DHT dht(DHT_PIN, DHTTYPE);
Servo myServo;
LiquidCrystal_I2C lcd(0x27, 16, 2);

// ================ VARIABLES ================

unsigned long lastSensorRead = 0;
unsigned long lastTelemetrySend = 0;

unsigned long wifiAttemptStart = 0;
unsigned long lastWiFiRetry = 0;
unsigned long lastWiFiStatusPrint = 0;

bool wifiAttemptInProgress = false;
bool wifiConnectedPreviously = false;

float temperature = NAN;
float humidity = NAN;

int pirValue = 0;

int flame1Value = HIGH;
int flame2Value = HIGH;

int mq2Value = HIGH;

// ================ WIFI DIAGNOSTICS ================

void printWiFiStatus() {
  wl_status_t status = WiFi.status();

  Serial.print("WiFi status code: ");
  Serial.println((int)status);

  switch (status) {
    case WL_NO_SSID_AVAIL:
      Serial.println("WiFi error: SSID not found.");
      break;

    case WL_CONNECT_FAILED:
      Serial.println("WiFi error: Connection failed. Check password/security.");
      break;

    case WL_CONNECTION_LOST:
      Serial.println("WiFi error: Connection lost.");
      break;

    case WL_DISCONNECTED:
      Serial.println("WiFi: Disconnected.");
      break;

    case WL_IDLE_STATUS:
      Serial.println("WiFi: Connection process is idle.");
      break;

    case WL_CONNECTED:
      Serial.println("WiFi: Connected.");
      break;

    default:
      Serial.println("WiFi: Unknown status.");
      break;
  }
}

// ================ WIFI CONNECTION ================

void startWiFiConnection() {
  Serial.println();
  Serial.println("================================");
  Serial.println("Starting WiFi connection...");
  Serial.print("SSID: ");
  Serial.println(WIFI_SSID);
  Serial.println("================================");

  WiFi.mode(WIFI_STA);
  WiFi.setAutoReconnect(true);
  WiFi.setSleep(false);
  WiFi.setHostname("SENTRIX-ESP32");

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

  wifiAttemptStart = millis();
  wifiAttemptInProgress = true;
  lastWiFiRetry = millis();
  lastWiFiStatusPrint = millis();
}

void manageWiFi() {
  unsigned long currentMillis = millis();

  // WiFi connected
  if (WiFi.status() == WL_CONNECTED) {
    wifiAttemptInProgress = false;

    if (!wifiConnectedPreviously) {
      Serial.println();
      Serial.println("================================");
      Serial.println("WiFi connected successfully!");

      Serial.print("Connected SSID: ");
      Serial.println(WiFi.SSID());

      Serial.print("ESP32 IP address: ");
      Serial.println(WiFi.localIP());

      Serial.print("Signal strength (RSSI): ");
      Serial.println(WiFi.RSSI());

      Serial.println("================================");

      wifiConnectedPreviously = true;
    }

    return;
  }

  // Connection was lost
  if (wifiConnectedPreviously) {
    Serial.println();
    Serial.println("WiFi connection lost.");
    wifiConnectedPreviously = false;
  }

  // Print status periodically while attempting to connect
  if (wifiAttemptInProgress &&
      currentMillis - lastWiFiStatusPrint >= 3000) {

    lastWiFiStatusPrint = currentMillis;

    Serial.print("Connecting to WiFi... Status: ");
    Serial.println((int)WiFi.status());
  }

  // Check connection timeout
  if (wifiAttemptInProgress &&
      currentMillis - wifiAttemptStart >= WIFI_CONNECT_TIMEOUT) {

    Serial.println();
    Serial.println("WiFi connection timed out.");
    printWiFiStatus();

    WiFi.disconnect(false, false);

    wifiAttemptInProgress = false;
    lastWiFiRetry = currentMillis;
  }

  // Retry after timeout
  if (!wifiAttemptInProgress &&
      currentMillis - lastWiFiRetry >= WIFI_RETRY_INTERVAL) {

    Serial.println("Retrying WiFi connection...");
    startWiFiConnection();
  }
}

// ================ SENSOR READING ================

void readSensors() {
  pirValue = digitalRead(PIR_PIN);

  flame1Value = digitalRead(FLAME1_PIN);
  flame2Value = digitalRead(FLAME2_PIN);

  mq2Value = digitalRead(MQ2_PIN);

  temperature = dht.readTemperature();
  humidity = dht.readHumidity();

  Serial.println();
  Serial.println("========== SENTRIX SENSOR DATA ==========");

  Serial.print("Temperature: ");

  if (isnan(temperature)) {
    Serial.println("DHT ERROR");
  } else {
    Serial.print(temperature);
    Serial.println(" C");
  }

  Serial.print("Humidity: ");

  if (isnan(humidity)) {
    Serial.println("DHT ERROR");
  } else {
    Serial.print(humidity);
    Serial.println(" %");
  }

  Serial.print("Motion: ");
  Serial.println(pirValue == HIGH ? "DETECTED" : "NONE");

  Serial.print("Gas: ");
  Serial.println(mq2Value == LOW ? "DETECTED" : "NONE");

  Serial.print("Flame 1: ");
  Serial.println(flame1Value == LOW ? "DETECTED" : "NONE");

  Serial.print("Flame 2: ");
  Serial.println(flame2Value == LOW ? "DETECTED" : "NONE");
}

// ================ LCD DISPLAY ================

void updateLCD() {
  lcd.setCursor(0, 0);
  lcd.print("                ");
  lcd.setCursor(0, 0);

  if (!isnan(temperature)) {
    lcd.print("T:");
    lcd.print(temperature, 1);
    lcd.print("C ");
  } else {
    lcd.print("T:ERROR ");
  }

  if (!isnan(humidity)) {
    lcd.print("H:");
    lcd.print(humidity, 0);
    lcd.print("%");
  }

  lcd.setCursor(0, 1);
  lcd.print("                ");
  lcd.setCursor(0, 1);

  lcd.print("P:");
  lcd.print(pirValue == HIGH ? 1 : 0);

  lcd.print(" G:");
  lcd.print(mq2Value == LOW ? 1 : 0);

  lcd.print(" F:");
  lcd.print(
    (flame1Value == LOW || flame2Value == LOW) ? 1 : 0
  );
}

// ================ SEND TELEMETRY ================

void sendTelemetry() {
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Telemetry skipped: WiFi offline.");
    return;
  }

  if (isnan(temperature)) {
    Serial.println("Telemetry skipped: invalid temperature.");
    return;
  }

  WiFiClient client;
  HTTPClient http;

  http.setTimeout(5000);

  if (!http.begin(client, TELEMETRY_URL)) {
    Serial.println("HTTP initialization failed.");
    return;
  }

  http.addHeader("Content-Type", "application/json");
  http.addHeader("X-API-Key", API_KEY);

  // 1 = detected, 0 = not detected
  int gasDetected = (mq2Value == LOW) ? 1 : 0;
  int motionDetected = (pirValue == HIGH) ? 1 : 0;

  char payload[160];

  snprintf(
    payload,
    sizeof(payload),
    "{\"temperature\":%.1f,\"gas\":%d,\"motion\":%d}",
    temperature,
    gasDetected,
    motionDetected
  );

  Serial.println();
  Serial.println("Sending telemetry...");
  Serial.println(payload);

  int responseCode = http.POST(payload);

  Serial.print("HTTP response: ");
  Serial.println(responseCode);

  if (responseCode > 0) {
    String response = http.getString();

    Serial.print("Backend response: ");
    Serial.println(response);
  } else {
    Serial.print("HTTP error: ");
    Serial.println(http.errorToString(responseCode));
  }

  http.end();
}

// ================ SETUP ================

void setup() {
  Serial.begin(115200);
  delay(1000);

  Serial.println();
  Serial.println("================================");
  Serial.println(" SENTRIX IOT MONITOR");
  Serial.println("================================");

  // Sensor pins
  pinMode(PIR_PIN, INPUT);
  pinMode(FLAME1_PIN, INPUT);
  pinMode(FLAME2_PIN, INPUT);
  pinMode(MQ2_PIN, INPUT);

  // Output pins
  pinMode(BUZZER_PIN, OUTPUT);
  pinMode(RELAY_PIN, OUTPUT);

  digitalWrite(BUZZER_PIN, LOW);

  // Active-LOW relay: HIGH means OFF
  // Keep pump OFF during startup
  digitalWrite(RELAY_PIN, HIGH);

  // DHT22
  dht.begin();

  // Servo
  myServo.setPeriodHertz(50);
  myServo.attach(SERVO_PIN, 500, 2400);
  myServo.write(90);

  // I2C LCD
  Wire.begin(21, 22);

  lcd.init();
  lcd.backlight();

  lcd.setCursor(0, 0);
  lcd.print("SENTRIX SYSTEM");

  lcd.setCursor(0, 1);
  lcd.print("Starting...");

  // Buzzer test
  digitalWrite(BUZZER_PIN, HIGH);
  delay(200);
  digitalWrite(BUZZER_PIN, LOW);

  // Start WiFi connection
  startWiFiConnection();

  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("SENTRIX READY");

  lcd.setCursor(0, 1);
  lcd.print("Connecting WiFi");

  lastSensorRead = millis();
  lastTelemetrySend = millis();
}

// ================ MAIN LOOP ================

void loop() {
  unsigned long currentMillis = millis();

  // Manage WiFi connection and reconnection
  manageWiFi();

  // Read sensors every 2 seconds
  if (currentMillis - lastSensorRead >= SENSOR_INTERVAL) {
    lastSensorRead = currentMillis;

    readSensors();
    updateLCD();
  }

  // Send telemetry every 5 seconds
  if (currentMillis - lastTelemetrySend >= TELEMETRY_INTERVAL) {
    lastTelemetrySend = currentMillis;

    sendTelemetry();
  }
}
