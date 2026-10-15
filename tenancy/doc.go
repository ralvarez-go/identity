// Package tenancy models who may sign in where: user pools, applications and
// application memberships.
//
// A pool is a set of users that share credentials and an email namespace. An
// application is an OIDC client whose code is the token audience and that
// selects exactly one pool; a pool can serve many applications. An
// application may require membership, in which case being in its pool is not
// enough to enter.
//
// Every deployment starts with a default pool and a default application
// (DefaultPoolID, DefaultApplicationID) that own all pre-existing users, roles
// and permissions, so single-application consumers need not use this package.
package tenancy
