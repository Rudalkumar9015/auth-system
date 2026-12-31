package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"
)

type User struct {
	Name         string
	Email        string
	PasswordHash string
}

type ResetToken struct {
	Email     string
	ExpiresAt time.Time
}

var (
	mu       sync.RWMutex
	users    = map[string]*User{}
	sessions = map[string]string{}     // sessionID -> userEmail
	tokens   = map[string]ResetToken{} // sha256(rawToken) -> ResetToken
	tmpl     = template.Must(template.ParseGlob("templates/*.html"))
)

func hashString(val string) string {
	sum := sha256.Sum256([]byte(val))
	return hex.EncodeToString(sum[:])
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl.ExecuteTemplate(w, page, data)
}

func signupHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		render(w, "signup.html", nil)
		return
	}

	name := strings.TrimSpace(r.FormValue("name"))
	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")

	mu.Lock()
	defer mu.Unlock()

	if _, exists := users[email]; exists {
		render(w, "signup.html", map[string]string{"Error": "Email is already registered."})
		return
	}

	users[email] = &User{
		Name:         name,
		Email:        email,
		PasswordHash: hashString(password), // Use bcrypt in production
	}

	render(w, "login.html", map[string]string{"Success": "Account created! Please sign in."})
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		render(w, "login.html", nil)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))
	password := r.FormValue("password")

	mu.RLock()
	user, exists := users[email]
	mu.RUnlock()

	if !exists || user.PasswordHash != hashString(password) {
		render(w, "login.html", map[string]string{"Error": "Invalid email or password."})
		return
	}

	sessionID, _ := randomToken()
	mu.Lock()
	sessions[sessionID] = email
	mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func dashboardHandler(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("session_id")
	if err != nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	mu.RLock()
	email, loggedIn := sessions[cookie.Value]
	user := users[email]
	mu.RUnlock()

	if !loggedIn || user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	render(w, "dashboard.html", user)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("session_id"); err == nil {
		mu.Lock()
		delete(sessions, cookie.Value)
		mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func forgotPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		render(w, "forgot.html", nil)
		return
	}

	email := strings.ToLower(strings.TrimSpace(r.FormValue("email")))

	mu.Lock()
	if _, exists := users[email]; exists {
		rawToken, _ := randomToken()
		tokens[hashString(rawToken)] = ResetToken{
			Email:     email,
			ExpiresAt: time.Now().Add(15 * time.Minute),
		}
		fmt.Printf("\n[PASSWORD RESET LINK] For %s:\nhttp://localhost:8080/reset-password?token=%s\n\n", email, rawToken)
	}
	mu.Unlock()

	render(w, "forgot.html", map[string]string{
		"Success": "If that email is registered, a password reset link has been sent (check terminal).",
	})
}

func resetPasswordHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		rawToken := r.URL.Query().Get("token")
		if rawToken == "" {
			http.Error(w, "Missing token", http.StatusBadRequest)
			return
		}
		render(w, "reset.html", map[string]string{"Token": rawToken})
		return
	}

	rawToken := r.FormValue("token")
	newPassword := r.FormValue("password")
	tokenHash := hashString(rawToken)

	mu.Lock()
	defer mu.Unlock()

	record, ok := tokens[tokenHash]
	if !ok || time.Now().After(record.ExpiresAt) {
		delete(tokens, tokenHash)
		render(w, "reset.html", map[string]string{"Error": "Invalid or expired reset link.", "Token": rawToken})
		return
	}

	if user, exists := users[record.Email]; exists {
		user.PasswordHash = hashString(newPassword)
		delete(tokens, tokenHash)
	}

	render(w, "login.html", map[string]string{"Success": "Password updated! Please sign in."})
}

func main() {
	http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})
	http.HandleFunc("/signup", signupHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/dashboard", dashboardHandler)
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/forgot-password", forgotPasswordHandler)
	http.HandleFunc("/reset-password", resetPasswordHandler)

	fmt.Println("Auth server running at http://localhost:8080")
	http.ListenAndServe(":8080", nil)
}
