const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { users } = require('../repositories');
const { HttpError } = require('../errors');
const { JWT_SECRET, JWT_EXPIRES } = require('../config');

const str = (v, max = 100) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
const publicUser = ({ passwordHash, createdAt, ...rest }) => rest;
const DUMMY = bcrypt.hashSync('dummy-password', 10); // constant-time-ish login for unknown emails

function register(b = {}) {
  if (!['student', 'company'].includes(b.role)) throw new HttpError(400, 'role must be student or company');
  if (!str(b.name) || !str(b.email, 120) || !/^\S+@\S+\.\S+$/.test(b.email)) throw new HttpError(400, 'valid name and email required');
  if (!str(b.password, 72) || b.password.length < 8) throw new HttpError(400, 'password must be 8-72 characters');
  const email = b.email.trim().toLowerCase();
  if (users.byEmail(email)) throw new HttpError(409, 'email already registered');
  const user = { name: b.name.trim(), email, role: b.role, passwordHash: bcrypt.hashSync(b.password, 10) };
  if (b.role === 'student') {
    if (!str(b.branch, 20)) throw new HttpError(400, 'branch required');
    if (typeof b.cgpa !== 'number' || b.cgpa < 0 || b.cgpa > 10) throw new HttpError(400, 'cgpa must be a number 0-10');
    if (!Number.isInteger(b.backlogs) || b.backlogs < 0 || b.backlogs > 50) throw new HttpError(400, 'backlogs must be an integer 0-50');
    Object.assign(user, { branch: b.branch.trim().toUpperCase(), cgpa: b.cgpa, backlogs: b.backlogs });
  }
  return publicUser(users.insert(user));
}
function login(b = {}) {
  const user = users.byEmail(String(b.email || '').trim().toLowerCase());
  const ok = bcrypt.compareSync(String(b.password || '').slice(0, 72), user ? user.passwordHash : DUMMY);
  if (!user || !ok) throw new HttpError(401, 'invalid credentials'); // same message: no user enumeration
  return { token: jwt.sign({ sub: user.id, role: user.role }, JWT_SECRET, { expiresIn: JWT_EXPIRES }), user: publicUser(user) };
}
function verify(token) {
  try { return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] }); } catch { throw new HttpError(401, 'invalid or expired token'); }
}
module.exports = { register, login, verify, publicUser };
