package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/bson/primitive"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"golang.org/x/crypto/bcrypt"
)

type config struct {
	addr               string
	mongoURI           string
	mongoDB            string
	mongoCollection    string
	accessSecret       string
	accessTTL          time.Duration
	refreshTTL         time.Duration
	bcryptCost         int
	shutdownTimeoutSec time.Duration
}

type app struct {
	cfg        config
	collection *mongo.Collection
}

type tokenPairResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type refreshRequest struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type refreshClaims struct {
	UserGUID string `json:"sub"`
	Session  string `json:"sid"`
	jwt.RegisteredClaims
}

type sessionDoc struct {
	ID               primitive.ObjectID `bson:"_id"`
	UserGUID         string             `bson:"user_guid"`
	RefreshHash      string             `bson:"refresh_hash"`
	AccessJTI        string             `bson:"access_jti"`
	CreatedAt        time.Time          `bson:"created_at"`
	UpdatedAt        time.Time          `bson:"updated_at"`
	ExpiresAt        time.Time          `bson:"expires_at"`
	Revoked          bool               `bson:"revoked"`
	RefreshReused    bool               `bson:"refresh_reused"`
	LastRefreshAt    *time.Time         `bson:"last_refresh_at,omitempty"`
	LastRefreshIP    string             `bson:"last_refresh_ip,omitempty"`
	LastRefreshAgent string             `bson:"last_refresh_agent,omitempty"`
}

func main() {
	cfg := loadConfig()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(cfg.mongoURI))
	if err != nil {
		log.Fatalf("mongo connect: %v", err)
	}
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.shutdownTimeoutSec)
		defer shutdownCancel()
		_ = client.Disconnect(shutdownCtx)
	}()

	collection := client.Database(cfg.mongoDB).Collection(cfg.mongoCollection)
	if err := ensureIndexes(ctx, collection); err != nil {
		log.Fatalf("ensure indexes: %v", err)
	}

	a := &app{cfg: cfg, collection: collection}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthz)
	mux.HandleFunc("GET /api/v1/token", a.issuePair)
	mux.HandleFunc("POST /api/v1/refresh", a.refreshPair)

	server := &http.Server{
		Addr:         cfg.addr,
		Handler:      withJSONContentType(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	log.Printf("server started on %s", cfg.addr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("listen: %v", err)
	}
}

func loadConfig() config {
	return config{
		addr:               getEnv("HTTP_ADDR", ":8080"),
		mongoURI:           getEnv("MONGO_URI", "mongodb://localhost:27017"),
		mongoDB:            getEnv("MONGO_DB", "authdb"),
		mongoCollection:    getEnv("MONGO_COLLECTION", "sessions"),
		accessSecret:       getEnv("ACCESS_SECRET", "change-me-in-prod"),
		accessTTL:          mustParseDuration(getEnv("ACCESS_TTL", "15m")),
		refreshTTL:         mustParseDuration(getEnv("REFRESH_TTL", "720h")),
		bcryptCost:         mustParseInt(getEnv("BCRYPT_COST", "12")),
		shutdownTimeoutSec: mustParseDuration(getEnv("SHUTDOWN_TIMEOUT", "10s")),
	}
}

func (a *app) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *app) issuePair(w http.ResponseWriter, r *http.Request) {
	guid := strings.TrimSpace(r.URL.Query().Get("guid"))
	if guid == "" {
		writeError(w, http.StatusBadRequest, "query param guid is required")
		return
	}

	sessionID := primitive.NewObjectID()
	accessJTI := primitive.NewObjectID().Hex()

	accessToken, err := a.buildAccessToken(guid, sessionID.Hex(), accessJTI)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create access token")
		return
	}

	refreshToken, err := generateRefreshToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create refresh token")
		return
	}

	refreshHash, err := bcrypt.GenerateFromPassword([]byte(refreshToken), a.cfg.bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot hash refresh token")
		return
	}

	now := time.Now().UTC()
	doc := sessionDoc{
		ID:            sessionID,
		UserGUID:      guid,
		RefreshHash:   string(refreshHash),
		AccessJTI:     accessJTI,
		CreatedAt:     now,
		UpdatedAt:     now,
		ExpiresAt:     now.Add(a.cfg.refreshTTL),
		Revoked:       false,
		RefreshReused: false,
	}

	if _, err := a.collection.InsertOne(r.Context(), doc); err != nil {
		writeError(w, http.StatusInternalServerError, "cannot save token pair")
		return
	}

	writeJSON(w, http.StatusOK, tokenPairResponse{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	})
}

func (a *app) refreshPair(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.AccessToken == "" || req.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "access_token and refresh_token are required")
		return
	}

	claims, err := a.parseAccessToken(req.AccessToken)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid access token")
		return
	}

	sessionID, err := primitive.ObjectIDFromHex(claims.Session)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid session")
		return
	}

	var current sessionDoc
	if err := a.collection.FindOne(r.Context(), bson.M{
		"_id":     sessionID,
		"revoked": false,
	}).Decode(&current); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			writeError(w, http.StatusUnauthorized, "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "cannot load session")
		return
	}

	if time.Now().UTC().After(current.ExpiresAt) {
		_, _ = a.collection.UpdateByID(r.Context(), sessionID, bson.M{
			"$set": bson.M{"revoked": true, "updated_at": time.Now().UTC()},
		})
		writeError(w, http.StatusUnauthorized, "refresh token expired")
		return
	}

	if current.UserGUID != claims.UserGUID || current.AccessJTI != claims.ID {
		_, _ = a.collection.UpdateByID(r.Context(), sessionID, bson.M{
			"$set": bson.M{
				"revoked":        true,
				"refresh_reused": true,
				"updated_at":     time.Now().UTC(),
			},
		})
		writeError(w, http.StatusUnauthorized, "token pair mismatch")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(current.RefreshHash), []byte(req.RefreshToken)); err != nil {
		_, _ = a.collection.UpdateByID(r.Context(), sessionID, bson.M{
			"$set": bson.M{
				"revoked":        true,
				"refresh_reused": true,
				"updated_at":     time.Now().UTC(),
			},
		})
		writeError(w, http.StatusUnauthorized, "invalid refresh token")
		return
	}

	newJTI := primitive.NewObjectID().Hex()
	newAccess, err := a.buildAccessToken(current.UserGUID, current.ID.Hex(), newJTI)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create access token")
		return
	}

	newRefresh, err := generateRefreshToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot create refresh token")
		return
	}

	newRefreshHash, err := bcrypt.GenerateFromPassword([]byte(newRefresh), a.cfg.bcryptCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot hash refresh token")
		return
	}

	now := time.Now().UTC()
	res, err := a.collection.UpdateOne(r.Context(), bson.M{
		"_id":        current.ID,
		"revoked":    false,
		"access_jti": current.AccessJTI,
		"refresh_hash": current.RefreshHash,
	}, bson.M{
		"$set": bson.M{
			"access_jti":         newJTI,
			"refresh_hash":       string(newRefreshHash),
			"updated_at":         now,
			"last_refresh_at":    now,
			"last_refresh_ip":    r.RemoteAddr,
			"last_refresh_agent": r.UserAgent(),
		},
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot rotate token pair")
		return
	}
	if res.MatchedCount == 0 {
		_, _ = a.collection.UpdateByID(r.Context(), current.ID, bson.M{
			"$set": bson.M{
				"revoked":        true,
				"refresh_reused": true,
				"updated_at":     now,
			},
		})
		writeError(w, http.StatusUnauthorized, "refresh token already used")
		return
	}

	writeJSON(w, http.StatusOK, tokenPairResponse{
		AccessToken:  newAccess,
		RefreshToken: newRefresh,
	})
}

func (a *app) buildAccessToken(guid, sessionID, jti string) (string, error) {
	now := time.Now().UTC()
	claims := refreshClaims{
		UserGUID: guid,
		Session:  sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   guid,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(a.cfg.accessTTL)),
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS512, claims)
	return tok.SignedString([]byte(a.cfg.accessSecret))
}

func (a *app) parseAccessToken(raw string) (*refreshClaims, error) {
	claims := &refreshClaims{}
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	token, err := parser.ParseWithClaims(raw, claims, func(t *jwt.Token) (interface{}, error) {
		if t.Method != jwt.SigningMethodHS512 {
			return nil, errors.New("unexpected signing method")
		}
		return []byte(a.cfg.accessSecret), nil
	})
	if err != nil || !token.Valid {
		return nil, errors.New("invalid access token")
	}
	if claims.Subject == "" || claims.Session == "" || claims.ID == "" {
		return nil, errors.New("missing required claims")
	}
	return claims, nil
}

func ensureIndexes(ctx context.Context, c *mongo.Collection) error {
	_, err := c.Indexes().CreateMany(ctx, []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetExpireAfterSeconds(0),
		},
		{
			Keys:    bson.D{{Key: "user_guid", Value: 1}},
			Options: options.Index(),
		},
	})
	return err
}

func generateRefreshToken() (string, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func withJSONContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func getEnv(key, fallback string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return v
}

func mustParseDuration(raw string) time.Duration {
	v, err := time.ParseDuration(raw)
	if err != nil {
		log.Fatalf("invalid duration %q: %v", raw, err)
	}
	return v
}

func mustParseInt(raw string) int {
	var v int
	if _, err := fmt.Sscanf(raw, "%d", &v); err != nil {
		log.Fatalf("invalid int %q: %v", raw, err)
	}
	return v
}
