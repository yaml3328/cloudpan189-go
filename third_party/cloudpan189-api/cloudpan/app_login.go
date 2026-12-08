// Copyright (c) 2020 tickstep.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// 电脑手机客户端API，例如MAC客户端
package cloudpan

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"github.com/tickstep/cloudpan189-api/cloudpan/apierror"
	"github.com/tickstep/cloudpan189-api/cloudpan/apiutil"
	"github.com/tickstep/library-go/crypto"
	"github.com/tickstep/library-go/logger"
	"github.com/tickstep/library-go/requester"
	"io"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type (
	AppLoginToken struct {
		SessionKey          string `json:"sessionKey"`
		SessionSecret       string `json:"sessionSecret"`
		FamilySessionKey    string `json:"familySessionKey"`
		FamilySessionSecret string `json:"familySessionSecret"`
		AccessToken         string `json:"accessToken"`
		RefreshToken        string `json:"refreshToken"`
		// 有效期的token
		SskAccessToken string `json:"sskAccessToken"`
		// token 过期时间点，时间戳ms
		SskAccessTokenExpiresIn int64  `json:"sskAccessTokenExpiresIn"`
		RsaPublicKey            string `json:"rsaPublicKey"`
	}

	appSessionResp struct {
		ResCode             int    `json:"res_code"`
		ResMessage          string `json:"res_message"`
		AccessToken         string `json:"accessToken"`
		FamilySessionKey    string `json:"familySessionKey"`
		FamilySessionSecret string `json:"familySessionSecret"`
		GetFileDiffSpan     int    `json:"getFileDiffSpan"`
		GetUserInfoSpan     int    `json:"getUserInfoSpan"`
		IsSaveName          string `json:"isSaveName"`
		KeepAlive           int    `json:"keepAlive"`
		LoginName           string `json:"loginName"`
		RefreshToken        string `json:"refreshToken"`
		SessionKey          string `json:"sessionKey"`
		SessionSecret       string `json:"sessionSecret"`
	}

	accessTokenResp struct {
		// token过期时间，默认30天
		ExpiresIn   int64  `json:"expiresIn"`
		AccessToken string `json:"accessToken"`
	}

	appRefreshUserSessionResp struct {
		XMLName             xml.Name `xml:"userSession"`
		ResCode             int      `json:"res_code" xml:"res_code"`
		ResMessage          string   `json:"res_message" xml:"res_message"`
		LoginName           string   `json:"loginName" xml:"loginName"`
		SessionKey          string   `json:"sessionKey" xml:"sessionKey"`
		SessionSecret       string   `json:"sessionSecret" xml:"sessionSecret"`
		KeepAlive           int      `json:"keepAlive" xml:"keepAlive"`
		GetFileDiffSpan     int      `json:"getFileDiffSpan" xml:"getFileDiffSpan"`
		GetUserInfoSpan     int      `json:"getUserInfoSpan" xml:"getUserInfoSpan"`
		FamilySessionKey    string   `json:"familySessionKey" xml:"familySessionKey"`
		FamilySessionSecret string   `json:"familySessionSecret" xml:"familySessionSecret"`
	}
)

var (
	appClient = requester.NewHTTPClient()
)

func AppLogin(username, password string) (result *AppLoginToken, error *apierror.ApiError) {
	return AppLoginWithCaptcha(username, password, nil)
}

// CaptchaPrompt receives a temporary captcha image path and returns the code entered by the user.
type CaptchaPrompt func(imagePath string) (string, error)

// AppLoginWithCaptcha performs the PC login flow and optionally prompts for an image captcha.
func AppLoginWithCaptcha(username, password string, prompt CaptchaPrompt) (result *AppLoginToken, apiErr *apierror.ApiError) {
	const (
		appID       = "9317140619"
		clientType  = "10020"
		accountType = "02"
		returnURL   = "https://m.cloud.189.cn/zhuanti/2020/loginErrorPc/index.html"
		authURL     = "https://open.e.189.cn"
		clientVer   = "7.2.4.0"
		channelID   = "web_cloud.189.cn"
	)

	result = &AppLoginToken{}
	appClient.ResetCookiejar()
	appClient.SetUserAgent("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

	loginQuery := url.Values{}
	loginQuery.Set("appId", appID)
	loginQuery.Set("clientType", clientType)
	loginQuery.Set("returnURL", returnURL)
	loginQuery.Set("timeStamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	loginURL := WEB_URL + "/api/portal/unifyLoginForPC.action?" + loginQuery.Encode()
	pageResp, err := appClient.Req("GET", loginURL, nil, map[string]string{
		"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	})
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	defer pageResp.Body.Close()
	pageBody, err := io.ReadAll(pageResp.Body)
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	if pageResp.StatusCode >= 400 {
		return nil, apierror.NewFailedApiError(fmt.Sprintf("获取 PC 登录页失败: HTTP %d", pageResp.StatusCode))
	}
	pageURL := pageResp.Request.URL
	pageQuery := pageURL.Query()
	lt := pageQuery.Get("lt")
	reqID := pageQuery.Get("reqId")
	paramID := pageQuery.Get("paramId")
	captchaToken := pageQuery.Get("captchaToken")
	page := string(pageBody)
	if lt == "" {
		lt = appLoginPageValue(page, `lt\s*=\s*["']([^"']+)`)
	}
	if reqID == "" {
		reqID = appLoginPageValue(page, `reqId\s*=\s*["']([^"']+)`)
	}
	if paramID == "" {
		paramID = appLoginPageValue(page, `paramId\s*=\s*["']([^"']+)`)
	}
	if captchaToken == "" {
		captchaToken = appLoginPageValue(page, `captchaToken'\s+value='([^']+)`)
	}
	if lt == "" || reqID == "" {
		return nil, apierror.NewFailedApiError("PC 登录页缺少 lt 或 reqId 参数")
	}

	userFinger := strconv.FormatInt(time.Now().UnixNano()%8999999999+1000000000, 10)
	headers := map[string]string{
		"REQID":        reqID,
		"lt":           lt,
		"user-finger":  userFinger,
		"Referer":      pageURL.String(),
		"Origin":       authURL,
		"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
	}
	if paramID == "" {
		confBody, fetchErr := appClient.Fetch("POST", authURL+"/api/logbox/oauth2/appConf.do", map[string]string{
			"version": "2.0",
			"appKey":  appID,
		}, headers)
		if fetchErr != nil {
			return nil, apierror.NewApiErrorWithError(fetchErr)
		}
		var appConf struct {
			Result interface{} `json:"result"`
			Msg    string      `json:"msg"`
			Data   struct {
				ParamID string `json:"paramId"`
			} `json:"data"`
		}
		if err := json.Unmarshal(confBody, &appConf); err != nil {
			return nil, apierror.NewFailedApiError("解析 appConf 失败: " + err.Error())
		}
		if !appLoginResultOK(appConf.Result) {
			return nil, apierror.NewFailedApiError("获取 PC 登录配置失败: " + appConf.Msg)
		}
		paramID = appConf.Data.ParamID
	}
	if paramID == "" {
		return nil, apierror.NewFailedApiError("PC 登录配置缺少 paramId")
	}

	encBody, err := appClient.Fetch("POST", authURL+"/api/logbox/config/encryptConf.do", map[string]string{
		"appId": appID,
	}, headers)
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	var encConf struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
		Data   struct {
			Pre    string `json:"pre"`
			PubKey string `json:"pubKey"`
		} `json:"data"`
	}
	if err := json.Unmarshal(encBody, &encConf); err != nil {
		return nil, apierror.NewFailedApiError("解析 encryptConf 失败: " + err.Error())
	}
	if encConf.Result != 0 || encConf.Data.PubKey == "" {
		return nil, apierror.NewFailedApiError("获取 RSA 公钥失败: " + encConf.Msg)
	}
	rsaKey := "-----BEGIN PUBLIC KEY-----\n" + encConf.Data.PubKey + "\n-----END PUBLIC KEY-----"
	result.RsaPublicKey = rsaKey
	rsaUsername, err := crypto.RsaEncrypt([]byte(rsaKey), []byte(username))
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	rsaPassword, err := crypto.RsaEncrypt([]byte(rsaKey), []byte(password))
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	encodeSecret := func(secret []byte) string {
		return encConf.Data.Pre + strings.ToUpper(fmt.Sprintf("%x", secret))
	}
	userValue := encodeSecret(rsaUsername)
	passwordValue := encodeSecret(rsaPassword)

	needCaptcha, err := appClient.Fetch("POST", authURL+"/api/logbox/oauth2/needcaptcha.do", map[string]string{
		"appKey":      appID,
		"accountType": accountType,
		"userName":    userValue,
	}, headers)
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	validateCode := ""
	if strings.TrimSpace(string(needCaptcha)) != "0" {
		captchaQuery := url.Values{}
		captchaQuery.Set("token", captchaToken)
		captchaQuery.Set("REQID", reqID)
		captchaQuery.Set("rnd", strconv.FormatInt(time.Now().UnixMilli(), 10))
		captchaURL := authURL + "/api/logbox/oauth2/picCaptcha.do?" + captchaQuery.Encode()
		imageResp, requestErr := appClient.Req("GET", captchaURL, nil, headers)
		if requestErr != nil {
			return nil, apierror.NewApiErrorWithError(requestErr)
		}
		imageData, readErr := io.ReadAll(imageResp.Body)
		_ = imageResp.Body.Close()
		if readErr != nil {
			return nil, apierror.NewApiErrorWithError(readErr)
		}
		imageFile, fileErr := os.CreateTemp("", "cloud189-captcha-*.png")
		if fileErr != nil {
			return nil, apierror.NewApiErrorWithError(fileErr)
		}
		imagePath := imageFile.Name()
		if _, fileErr = imageFile.Write(imageData); fileErr != nil {
			_ = imageFile.Close()
			_ = os.Remove(imagePath)
			return nil, apierror.NewApiErrorWithError(fileErr)
		}
		_ = imageFile.Close()
		if prompt == nil {
			return nil, apierror.NewApiError(apierror.ApiCodeNeedCaptchaCode, "需要图形验证码，请查看图片: "+imagePath)
		}
		defer os.Remove(imagePath)
		validateCode, err = prompt(imagePath)
		if err != nil {
			return nil, apierror.NewApiErrorWithError(err)
		}
	}

	loginBody, err := appClient.Fetch("POST", authURL+"/api/logbox/oauth2/loginSubmit.do", map[string]string{
		"version":         "v2.0",
		"apToken":         "",
		"appKey":          appID,
		"pageKey":         "normal",
		"accountType":     accountType,
		"userName":        userValue,
		"password":        passwordValue,
		"epd":             passwordValue,
		"captchaType":     "",
		"validateCode":    validateCode,
		"smsValidateCode": "",
		"captchaToken":    captchaToken,
		"returnUrl":       returnURL,
		"dynamicCheck":    "FALSE",
		"clientType":      clientType,
		"cb_SaveName":     "1",
		"isOauth2":        "false",
		"state":           "",
		"paramId":         paramID,
	}, headers)
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	loginResult := &loginResult{}
	if err := json.Unmarshal(loginBody, loginResult); err != nil {
		return nil, apierror.NewFailedApiError("解析登录响应失败: " + err.Error())
	}
	if loginResult.Result != 0 {
		return nil, apierror.NewFailedApiError(loginResult.Msg)
	}
	if loginResult.ToUrl == "" {
		return nil, apierror.NewFailedApiError("登录成功响应缺少 toUrl")
	}

	sessionQuery := url.Values{}
	sessionQuery.Set("clientType", "TELEPC")
	sessionQuery.Set("version", clientVer)
	sessionQuery.Set("channelId", channelID)
	sessionQuery.Set("rand", fmt.Sprintf("%d_%d", time.Now().UnixNano()%100000, time.Now().UnixNano()%10000000000))
	sessionQuery.Set("returnType", "JSON")
	sessionQuery.Set("redirectURL", loginResult.ToUrl)
	sessionURL := API_URL + "/getSessionForPC.action?" + sessionQuery.Encode()
	sessionBody, err := appClient.Fetch("POST", sessionURL, nil, map[string]string{
		"Accept":       "application/json;charset=UTF-8",
		"X-Request-ID": apiutil.XRequestId(),
	})
	if err != nil {
		return nil, apierror.NewApiErrorWithError(err)
	}
	session := &appSessionResp{}
	if err := json.Unmarshal(sessionBody, session); err != nil {
		return nil, apierror.NewFailedApiError("解析 session 响应失败: " + err.Error())
	}
	if session.ResCode != 0 {
		return nil, apierror.NewFailedApiError("获取 session 失败: " + session.ResMessage)
	}
	if session.SessionKey == "" || session.AccessToken == "" {
		return nil, apierror.NewFailedApiError("PC 登录响应缺少 sessionKey 或 accessToken")
	}
	result.SessionKey = session.SessionKey
	result.SessionSecret = session.SessionSecret
	result.FamilySessionKey = session.FamilySessionKey
	result.FamilySessionSecret = session.FamilySessionSecret
	result.AccessToken = session.AccessToken
	result.RefreshToken = session.RefreshToken

	// 保留旧库所需的 SSK token 获取步骤。
	fullURL := API_URL + "/open/oauth2/getAccessTokenBySsKey.action?sessionKey=" + url.QueryEscape(session.SessionKey)
	timestamp := apiutil.Timestamp()
	signParams := map[string]string{
		"Timestamp":  strconv.Itoa(timestamp),
		"sessionKey": session.SessionKey,
		"AppKey":     "601102120",
	}
	sskBody, err := appClient.Fetch("GET", fullURL, nil, map[string]string{
		"AppKey":    "601102120",
		"Signature": apiutil.SignatureOfMd5(signParams),
		"Sign-Type": "1",
		"Accept":    "application/json",
		"Timestamp": strconv.Itoa(timestamp),
	})
	if err != nil {
		// The CLI uses the PC session/access tokens above. SSK is an additional
		// legacy token and is not required for its file operations.
		logger.Verboseln("get optional SSK accessToken failed: ", err.Error())
		return result, nil
	}
	ssk := &accessTokenResp{}
	if err := json.Unmarshal(sskBody, ssk); err != nil {
		logger.Verboseln("parse optional SSK accessToken response failed: ", err.Error())
		return result, nil
	}
	result.SskAccessTokenExpiresIn = ssk.ExpiresIn
	result.SskAccessToken = ssk.AccessToken
	return result, nil
}

func appLoginPageValue(page, pattern string) string {
	match := regexp.MustCompile(pattern).FindStringSubmatch(page)
	if len(match) < 2 {
		return ""
	}
	return match[1]
}

func appLoginResultOK(result interface{}) bool {
	switch value := result.(type) {
	case nil:
		return true
	case string:
		return value == "" || value == "0"
	case float64:
		return value == 0
	case int:
		return value == 0
	default:
		return false
	}
}

// getSessionByAccessToken 通过appSessionResp.accessToken刷新session信息
func getSessionByAccessToken(accessToken string) (*appRefreshUserSessionResp, *apierror.ApiError) {
	query := url.Values{}
	query.Set("appId", "9317140619")
	query.Set("accessToken", accessToken)
	query.Set("clientType", "TELEPC")
	query.Set("version", "7.2.4.0")
	query.Set("channelId", "web_cloud.189.cn")
	query.Set("rand", fmt.Sprintf("%d_%d", time.Now().UnixNano()%100000, time.Now().UnixNano()%10000000000))
	query.Set("returnType", "JSON")
	fullURL := API_URL + "/getSessionForPC.action?" + query.Encode()
	headers := map[string]string{
		"X-Request-ID": apiutil.XRequestId(),
	}
	logger.Verboseln("do request url: " + API_URL + "/getSessionForPC.action")
	body, err1 := appClient.Fetch("GET", fullURL, nil, headers)
	if err1 != nil {
		logger.Verboseln("getSessionByAccessToken occurs error: ", err1.Error())
		return nil, apierror.NewApiErrorWithError(err1)
	}
	item := &appRefreshUserSessionResp{}
	if err := xml.Unmarshal(body, item); err != nil {
		if jsonErr := json.Unmarshal(body, item); jsonErr != nil {
			logger.Verboseln("getSessionByAccessToken parse response failed")
			return nil, apierror.NewApiErrorWithError(err)
		}
	}
	return item, nil
}
