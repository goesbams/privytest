package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"time"
)

const (
	apiKey       = "Kripto_Sukses"
	apiSecret    = "k3yFlPzhwQECugd5bg4fQH9UkW2viVym"
	clientID     = "Kripto_Sukses"
	clientSecret = "k3yFlPzhwQECugd5bg4fQH9UkW2viVym"
	baseURL      = "https://api-b2b.dcistg.id"
)

// ================== Struct for Token ==================
type TokenResponse struct {
	Message string `json:"message"`
	Data    struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int    `json:"expires_in"`
	} `json:"data"`
}

func main() {
	fmt.Println("🔑 Getting OAuth2 Token...")
	token, err := getAccessToken()
	if err != nil {
		panic(err)
	}
	fmt.Println("✅ Access Token:", token)

	fmt.Println("🧾 Generating and sending Register API request...")

	// ======== REQUEST BODY (correct field names) ========
	bodyData := map[string]interface{}{
		"referenceNumber": "KRIPTO00000001",
		"channelId":       "Kripto_Sukses001",
		"info":            "Initial registration",
		"email":           "user.test@gmail.com",
		"phone":           "081234567890",
		"nik":             "3302185203930001",
		"name":            "John Doe",
		"dob":             "1993-03-12",
		"selfie":          "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y7d4S0AAAAASUVORK5CYII=",
		"identity":        "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y7d4S0AAAAASUVORK5CYII=",
	}

	// ======== GENERATE SIGNATURE ========
	signature, timestamp := generateSignature(bodyData)
	fmt.Println("✅ Signature:", signature)
	fmt.Println("🕒 Timestamp:", timestamp)

	// ======== SEND REGISTER ========
	err = sendRegisterRequest(token, signature, timestamp, bodyData)
	if err != nil {
		panic(err)
	}
}

// =======================================================
// STEP 1 - Request OAuth2 Token
// =======================================================
func getAccessToken() (string, error) {
	url := baseURL + "/oauth2/api/v1/token"

	body := map[string]string{
		"client_id":     clientID,
		"client_secret": clientSecret,
		"grant_type":    "client_credentials",
	}
	jsonBody, _ := json.Marshal(body)

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(jsonBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	fmt.Println("🔐 Token Response:", string(respBody))

	var tokenResp TokenResponse
	err = json.Unmarshal(respBody, &tokenResp)
	if err != nil {
		return "", err
	}

	return tokenResp.Data.AccessToken, nil
}

// =======================================================
// STEP 2 - Generate Privy Signature
// =======================================================
func generateSignature(bodyData map[string]interface{}) (string, string) {
	// Exclude binary fields
	excluded := map[string]bool{
		// "ktp":             true,
		"identity": true,
		"selfie":   true,
		// "document":        true,
		// "supporting_docs": true,
	}
	filtered := make(map[string]interface{})
	for k, v := range bodyData {
		if !excluded[k] {
			filtered[k] = v
		}
	}

	// Minify JSON
	filteredJSON, _ := json.Marshal(filtered)
	rawBody := string(filteredJSON)
	fmt.Println("🧾 Filtered JSON:", rawBody)

	// Jakarta timezone (+07)
	loc, _ := time.LoadLocation("Asia/Jakarta")
	timestamp := time.Now().In(loc).Format("2006-01-02T15:04:05+07:00")

	// MD5 → Base64
	md5Sum := md5.Sum([]byte(rawBody))
	bodyMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])

	rawSignature := fmt.Sprintf("%s:%s:%s:%s", timestamp, apiKey, "POST", bodyMD5)
	fmt.Println("🧮 Raw Signature String:", rawSignature)

	// HMAC-SHA256 → Base64
	mac := hmac.New(sha256.New, []byte(apiSecret))
	mac.Write([]byte(rawSignature))
	hmacBase64 := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	// Final Signature → Base64(apiKey:hmacBase64)
	authString := fmt.Sprintf("%s:%s", apiKey, hmacBase64)
	signature := base64.StdEncoding.EncodeToString([]byte(authString))

	return signature, timestamp
}

// =======================================================
// STEP 3 - Send Register API Request
// =======================================================
func sendRegisterRequest(token, signature, timestamp string, bodyData map[string]interface{}) error {
	url := baseURL + "/web/api/v2/register"

	reqBody, _ := json.Marshal(bodyData)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(reqBody))
	if err != nil {
		return err
	}

	reqID := fmt.Sprintf("%d", rand.Int63n(9e15)+1e15)

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Request-ID", reqID)
	req.Header.Set("Timestamp", timestamp)
	req.Header.Set("Signature", signature)
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	bodyResp, _ := io.ReadAll(resp.Body)
	fmt.Println("📩 Response Code:", resp.StatusCode)
	fmt.Println("📩 Response Body:\n", string(bodyResp))

	return nil
}
