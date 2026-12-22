// Firebase Web SDK (v11 modular CDN ESM) — connected to project workflow-11ffd.
import { initializeApp, getApps, getApp } from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-app.js';
import {
  getAuth,
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
  updateProfile,
  sendEmailVerification,
  sendPasswordResetEmail,
  reload,
  signOut
} from 'https://www.gstatic.com/firebasejs/11.4.0/firebase-auth.js';

export const UNVERIFIED_EMAIL_MSG = 'Your email address is not verified. Please verify your email before continuing.';

export const firebaseConfig = {
  apiKey: 'AIzaSyANJgYD3-7zL2w8vo7Zv21fMMi_dNjB64w',
  authDomain: 'workflow-11ffd.firebaseapp.com',
  projectId: 'workflow-11ffd',
  storageBucket: 'workflow-11ffd.firebasestorage.app',
  messagingSenderId: '417599441843',
  appId: '1:417599441843:web:63669671232b2698bd99c6'
};

export const app = getApps().length ? getApp() : initializeApp(firebaseConfig);
export const auth = getAuth(app);
export const googleProvider = new GoogleAuthProvider();
googleProvider.setCustomParameters({ prompt: 'select_account' });

function verificationSettings() {
  return {
    url: `${window.location.origin}/app`,
    handleCodeInApp: false
  };
}

let authReadyPromise = null;
export function waitForAuthReady() {
  if (!authReadyPromise) {
    authReadyPromise = new Promise(resolve => {
      const unsub = onAuthStateChanged(auth, user => {
        unsub();
        resolve(user);
      }, () => {
        resolve(null);
      });
    });
  }
  return authReadyPromise;
}

export function onAuthChange(cb) {
  return onAuthStateChanged(auth, cb);
}

export async function firebaseSignUp(email, password, displayName) {
  const credential = await createUserWithEmailAndPassword(auth, email, password);
  if (displayName) {
    await updateProfile(credential.user, { displayName: String(displayName).trim() });
  }
  let verificationSent = false;
  let verificationError = null;
  try {
    await sendEmailVerification(credential.user, verificationSettings());
    verificationSent = true;
  } catch (err) {
    verificationError = err;
  }
  const idToken = await credential.user.getIdToken(true);
  return {
    user: credential.user,
    idToken,
    uid: credential.user.uid,
    emailVerified: Boolean(credential.user.emailVerified),
    verificationSent,
    verificationError
  };
}

export async function firebaseResendVerification(user = auth.currentUser) {
  if (!user) {
    const err = new Error('Please sign in again to resend your verification email.');
    err.code = 'auth/no-current-user';
    throw err;
  }
  await sendEmailVerification(user, verificationSettings());
  return true;
}

export async function firebaseReloadUser(user = auth.currentUser) {
  if (!user) {
    return { user: null, emailVerified: false, idToken: '' };
  }
  await reload(user);
  const refreshed = auth.currentUser || user;
  const idToken = await refreshed.getIdToken(true);
  return {
    user: refreshed,
    emailVerified: Boolean(refreshed.emailVerified),
    idToken
  };
}

export async function firebaseSignIn(email, password) {
  const credential = await signInWithEmailAndPassword(auth, email, password);
  if (!credential.user.emailVerified) {
    try { await reload(credential.user); } catch {}
  }
  const current = auth.currentUser || credential.user;
  const idToken = await current.getIdToken(true);
  return {
    user: current,
    idToken,
    uid: current.uid,
    emailVerified: Boolean(current.emailVerified)
  };
}

export async function firebaseResetPassword(email) {
  await sendPasswordResetEmail(auth, email);
}

export async function signInWithGoogle() {
  const credential = await signInWithPopup(auth, googleProvider);
  const idToken = await credential.user.getIdToken();
  return { user: credential.user, idToken, uid: credential.user.uid, emailVerified: Boolean(credential.user.emailVerified) };
}

export async function firebaseSignOut() {
  try {
    await signOut(auth);
  } catch {
    // Ignore sign-out errors if no active Firebase session exists.
  }
}
