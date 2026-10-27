// Package identity is the application-service (use-case) layer of the identity
// module: who a user is and how they prove it. It sequences across the user,
// auth, pat, tenancy and serviceaccount contexts and email to fulfill whole
// flows (Register, Login, ResetPassword, ...) without embedding business
// rules, which live in the context packages.
//
// A consuming service creates one *Service per process with New and calls
// its coarse methods from its transport handlers. NewFromDeps is the
// deprecated form without options.
//
// The module's layout is feature-first: user, auth, pat, tenancy and
// serviceaccount each own their model, ports and use cases, with adapters as
// sibling packages named for the technology (auth/postgres, auth/valkey,
// auth/jwt, ...). scope carries the pool and application a call acts in on the
// context. tokenhash derives the stored digest of a bearer secret, and migrate
// applies the schema.
package identity
