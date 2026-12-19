import express from 'express';
import cors from 'cors';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getDb, saveDb, makeId } from './db.js';
import { hashPassword, verifyPassword, signToken, verifyToken, sanitizeUser } from './auth.js';
import { SKILL_CATEGORIES, OPPORTUNITY_CATEGORIES } from './seed.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 4000);

app.use(cors());
app.use(express.json({ limit: '2mb' }));

// Extract user if Authorization Bearer token is valid
app.use((req, _res, next) => {
  const header = req.headers.authorization || '';
  if (header.startsWith('Bearer ')) {
    const token = header.slice(7).trim();
    const payload = verifyToken(token);
    if (payload?.sub) {
      const db = getDb();
      const user = db.users.find((u) => u.id === payload.sub);
      if (user) req.user = user;
    }
  }
  next();
});

function requireAuth(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Please sign in to perform this action.' });
  }
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) {
    return res.status(401).json({ error: 'Please sign in first.' });
  }
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Administrator access required.' });
  }
  next();
}

function getInitials(name = 'ST') {
  return name
    .trim()
    .split(/\s+/)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() || '')
    .join('') || 'ST';
}

const AVATAR_COLORS = ['#4F46E5', '#7C3AED', '#0284C7', '#059669', '#D97706', '#E11D48', '#2563EB'];

function publicUserMap(db) {
  const map = new Map();
  for (const u of db.users) {
    map.set(u.id, {
      id: u.id,
      name: u.name,
      initials: u.initials,
      avatarColor: u.avatarColor,
      branch: u.branch,
      year: u.year,
      college: u.college,
      role: u.role,
      mentorEnabled: u.mentorEnabled,
    });
  }
  return map;
}

// Health & Metadata
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'unibridge-api', timestamp: new Date().toISOString() });
});

app.get('/api/meta', (_req, res) => {
  res.json({
    isDemoData: true,
    note: 'UniBridge prototype uses clearly labelled illustrative demo data.',
    skillCategories: SKILL_CATEGORIES,
    opportunityCategories: OPPORTUNITY_CATEGORIES,
    helpCategories: [
      'Academics',
      'Tech Support',
      'Labs & Equipment',
      'Lost & Found',
      'Hostels & Mess',
      'Events & Clubs',
      'Transport',
      'Other',
    ],
  });
});

// Live stats derived from DB records, explicitly marked as demo data
app.get('/api/stats', (_req, res) => {
  const db = getDb();
  const studentsCount = db.users.filter((u) => u.role === 'student').length;
  const activeOrCompletedSwaps = db.skillSwaps.filter((s) => ['active', 'completed'].includes(s.status)).length;
  const completedSwaps = db.skillSwaps.filter((s) => s.status === 'completed').length;
  const teamsCount = db.projects.length;
  const openTeamsCount = db.projects.filter((p) => p.status === 'open').length;
  const opportunitiesCount = db.opportunities.length;
  const helpCompletedCount = db.helpRequests.filter((h) => h.status === 'resolved').length;
  const mentorsCount = db.users.filter((u) => u.mentorEnabled).length;

  res.json({
    isDemoData: true,
    disclaimer: 'Illustrative demo statistics computed from seeded hackathon prototype data — not live campus telemetry.',
    studentsConnected: studentsCount,
    skillsExchanged: activeOrCompletedSwaps,
    skillsCompleted: completedSwaps,
    teamsFormed: teamsCount,
    openTeams: openTeamsCount,
    opportunitiesDiscovered: opportunitiesCount,
    helpRequestsCompleted: helpCompletedCount,
    mentorsAvailable: mentorsCount,
  });
});

// ---------- AUTH ----------
app.post('/api/auth/register', (req, res) => {
  const { name, email, password, branch, year, college, bio } = req.body || {};
  if (!name?.trim() || !email?.trim() || !password || password.length < 6) {
    return res.status(400).json({ error: 'Name, valid email, and password (6+ chars) are required.' });
  }
  const db = getDb();
  const normalizedEmail = email.trim().toLowerCase();
  if (db.users.some((u) => u.email.toLowerCase() === normalizedEmail)) {
    return res.status(409).json({ error: 'An account with this email already exists.' });
  }
  const newUser = {
    id: makeId('u'),
    name: name.trim(),
    email: normalizedEmail,
    passwordHash: hashPassword(password),
    role: 'student',
    avatarColor: AVATAR_COLORS[db.users.length % AVATAR_COLORS.length],
    initials: getInitials(name),
    college: college?.trim() || 'Horizon Institute of Technology (Demo)',
    branch: branch?.trim() || 'Computer Science',
    year: year?.trim() || '1st Year',
    bio: bio?.trim() || 'Excited to exchange skills, find project teammates, and grow on UniBridge.',
    skillsTeach: [],
    skillsLearn: [],
    mentorEnabled: false,
    mentorAreas: [],
    mentorAvailability: '',
    mentorRating: null,
    mentorSessionsCompleted: 0,
    links: { github: '', linkedin: '', portfolio: '' },
    achievements: [],
    portfolioProjects: [],
    bookmarkedOpportunityIds: [],
    createdAt: new Date().toISOString(),
  };
  db.users.push(newUser);
  saveDb(db);
  const token = signToken({ sub: newUser.id, role: newUser.role });
  res.status(201).json({ token, user: sanitizeUser(newUser) });
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (!email?.trim() || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const db = getDb();
  const user = db.users.find((u) => u.email.toLowerCase() === email.trim().toLowerCase());
  if (!user || !verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }
  const token = signToken({ sub: user.id, role: user.role });
  res.json({ token, user: sanitizeUser(user) });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({ user: sanitizeUser(req.user) });
});

app.patch('/api/auth/profile', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  if (!user) return res.status(404).json({ error: 'User not found.' });

  const allowed = [
    'name',
    'college',
    'branch',
    'year',
    'bio',
    'skillsTeach',
    'skillsLearn',
    'mentorEnabled',
    'mentorAreas',
    'mentorAvailability',
    'links',
  ];
  for (const key of allowed) {
    if (req.body?.[key] !== undefined) {
      user[key] = req.body[key];
    }
  }
  if (req.body?.name) user.initials = getInitials(req.body.name);
  saveDb(db);
  res.json({ user: sanitizeUser(user) });
});

// Portfolio achievements & projects
app.post('/api/users/me/achievements', requireAuth, (req, res) => {
  const { title, issuer, date, type } = req.body || {};
  if (!title?.trim()) return res.status(400).json({ error: 'Achievement title is required.' });
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  const item = {
    id: makeId('ach'),
    title: title.trim(),
    issuer: issuer?.trim() || 'Campus / Community',
    date: date?.trim() || new Date().toISOString().slice(0, 7),
    type: type?.trim() || 'Achievement',
  };
  user.achievements = [item, ...(user.achievements || [])];
  saveDb(db);
  res.status(201).json({ achievement: item, user: sanitizeUser(user) });
});

app.delete('/api/users/me/achievements/:achId', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  user.achievements = (user.achievements || []).filter((a) => a.id !== req.params.achId);
  saveDb(db);
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/users/me/projects', requireAuth, (req, res) => {
  const { title, description, tags, link } = req.body || {};
  if (!title?.trim()) return res.status(400).json({ error: 'Project title is required.' });
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  const item = {
    id: makeId('pp'),
    title: title.trim(),
    description: description?.trim() || '',
    tags: Array.isArray(tags) ? tags : [],
    link: link?.trim() || '',
  };
  user.portfolioProjects = [item, ...(user.portfolioProjects || [])];
  saveDb(db);
  res.status(201).json({ project: item, user: sanitizeUser(user) });
});

app.delete('/api/users/me/projects/:projId', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  user.portfolioProjects = (user.portfolioProjects || []).filter((p) => p.id !== req.params.projId);
  saveDb(db);
  res.json({ user: sanitizeUser(user) });
});

// ---------- USERS DIRECTORY ----------
app.get('/api/users', (req, res) => {
  const db = getDb();
  const { search = '', skill = '', category = '', branch = '', year = '', mentorsOnly = '' } = req.query;
  const q = String(search).toLowerCase().trim();
  const sk = String(skill).toLowerCase().trim();
  const cat = String(category).trim();
  const br = String(branch).trim();
  const yr = String(year).trim();

  let list = db.users.filter((u) => u.role === 'student');
  if (mentorsOnly === 'true') list = list.filter((u) => u.mentorEnabled);
  if (br && br !== 'All') list = list.filter((u) => u.branch === br);
  if (yr && yr !== 'All') list = list.filter((u) => u.year === yr);
  if (cat && cat !== 'All') {
    list = list.filter(
      (u) =>
        (u.skillsTeach || []).some((s) => s.category === cat) ||
        (u.skillsLearn || []).some((s) => s.category === cat)
    );
  }
  if (sk) {
    list = list.filter((u) =>
      (u.skillsTeach || []).some((s) => s.name.toLowerCase().includes(sk))
    );
  }
  if (q) {
    list = list.filter(
      (u) =>
        u.name.toLowerCase().includes(q) ||
        u.branch.toLowerCase().includes(q) ||
        (u.bio || '').toLowerCase().includes(q) ||
        (u.skillsTeach || []).some((s) => s.name.toLowerCase().includes(q) || s.category.toLowerCase().includes(q)) ||
        (u.skillsLearn || []).some((s) => s.name.toLowerCase().includes(q)) ||
        (u.mentorAreas || []).some((a) => a.toLowerCase().includes(q))
    );
  }
  res.json({ users: list.map(sanitizeUser) });
});

app.get('/api/users/:id', (req, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Student not found.' });
  const completedSwaps = db.skillSwaps.filter(
    (s) => (s.fromUserId === user.id || s.toUserId === user.id) && s.status === 'completed'
  ).length;
  const activeTeams = db.projects.filter((p) => (p.currentMembers || []).includes(user.id)).length;
  const helpResolved = db.helpRequests.filter(
    (h) => h.status === 'resolved' && (h.offers || []).some((o) => o.authorId === user.id)
  ).length;
  const mentorshipsCount = db.mentorships.filter(
    (m) => (m.mentorId === user.id || m.menteeId === user.id) && ['active', 'completed'].includes(m.status)
  ).length;

  res.json({
    user: sanitizeUser(user),
    metrics: { completedSwaps, activeTeams, helpResolved, mentorshipsCount },
  });
});

// ---------- SKILLSWAP ----------
app.get('/api/skillswaps/matches', (req, res) => {
  const db = getDb();
  const current = req.user || db.users.find((u) => u.id === 'u_aarav');
  if (!current) return res.json({ matches: [] });

  const myTeach = new Set((current.skillsTeach || []).map((s) => s.name.toLowerCase()));
  const myLearn = new Set((current.skillsLearn || []).map((s) => s.name.toLowerCase()));

  const matches = db.users
    .filter((u) => u.role === 'student' && u.id !== current.id)
    .map((candidate) => {
      const theyTeachMe = (candidate.skillsTeach || []).filter((s) => myLearn.has(s.name.toLowerCase()));
      const iTeachThem = (candidate.skillsLearn || []).filter((s) => myTeach.has(s.name.toLowerCase()));
      let matchType = 'explore';
      let score = 15;
      if (theyTeachMe.length > 0 && iTeachThem.length > 0) {
        matchType = 'mutual';
        score = Math.min(99, 75 + theyTeachMe.length * 10 + iTeachThem.length * 10);
      } else if (theyTeachMe.length > 0) {
        matchType = 'can_teach_you';
        score = 62 + theyTeachMe.length * 8;
      } else if (iTeachThem.length > 0) {
        matchType = 'wants_your_skill';
        score = 52 + iTeachThem.length * 8;
      }
      return {
        user: sanitizeUser(candidate),
        theyTeachMe,
        iTeachThem,
        matchType,
        score: Math.min(99, score),
      };
    })
    .sort((a, b) => b.score - a.score);

  res.json({ referenceUserId: current.id, matches });
});

app.get('/api/skillswaps', (req, res) => {
  const db = getDb();
  const users = publicUserMap(db);
  const scope = req.query.scope || 'mine';
  let list = db.skillSwaps;
  if (scope === 'mine' && req.user) {
    list = list.filter((s) => s.fromUserId === req.user.id || s.toUserId === req.user.id);
  }
  const enriched = list
    .map((s) => ({
      ...s,
      fromUser: users.get(s.fromUserId) || null,
      toUser: users.get(s.toUserId) || null,
    }))
    .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
  res.json({ skillSwaps: enriched });
});

app.post('/api/skillswaps', requireAuth, (req, res) => {
  const { toUserId, teachSkill, learnSkill, category, message } = req.body || {};
  if (!toUserId || !teachSkill?.trim() || !learnSkill?.trim()) {
    return res.status(400).json({ error: 'Recipient, skill to teach, and skill to learn are required.' });
  }
  if (toUserId === req.user.id) {
    return res.status(400).json({ error: 'You cannot send a SkillSwap request to yourself.' });
  }
  const db = getDb();
  if (!db.users.some((u) => u.id === toUserId)) {
    return res.status(404).json({ error: 'Recipient student not found.' });
  }
  const swap = {
    id: makeId('ss'),
    fromUserId: req.user.id,
    toUserId,
    teachSkill: teachSkill.trim(),
    learnSkill: learnSkill.trim(),
    category: category?.trim() || 'Other Skills',
    message: message?.trim() || `Hi! Would love to swap ${teachSkill.trim()} for ${learnSkill.trim()}.`,
    status: 'pending',
    session: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  db.skillSwaps.unshift(swap);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({
    skillSwap: { ...swap, fromUser: users.get(swap.fromUserId), toUser: users.get(swap.toUserId) },
  });
});

app.patch('/api/skillswaps/:id', requireAuth, (req, res) => {
  const db = getDb();
  const swap = db.skillSwaps.find((s) => s.id === req.params.id);
  if (!swap) return res.status(404).json({ error: 'SkillSwap not found.' });
  const isParticipant = swap.fromUserId === req.user.id || swap.toUserId === req.user.id;
  if (!isParticipant && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Not authorized to update this exchange.' });
  }
  const { status, session } = req.body || {};
  if (status) {
    const allowedStatuses = ['pending', 'active', 'rejected', 'completed'];
    if (!allowedStatuses.includes(status)) {
      return res.status(400).json({ error: 'Invalid status value.' });
    }
    swap.status = status;
  }
  if (session !== undefined) {
    swap.session = session;
  }
  swap.updatedAt = new Date().toISOString();
  saveDb(db);
  const users = publicUserMap(db);
  res.json({
    skillSwap: { ...swap, fromUser: users.get(swap.fromUserId), toUser: users.get(swap.toUserId) },
  });
});

// ---------- FIND YOUR TEAMMATE (PROJECTS) ----------
app.get('/api/projects', (req, res) => {
  const db = getDb();
  const users = publicUserMap(db);
  const { search = '', type = '', skill = '', status = '' } = req.query;
  const q = String(search).toLowerCase().trim();
  const sk = String(skill).toLowerCase().trim();

  let list = [...db.projects];
  if (type && type !== 'All') list = list.filter((p) => p.type === type);
  if (status && status !== 'All') list = list.filter((p) => p.status === status);
  if (sk) {
    list = list.filter((p) => (p.requiredSkills || []).some((s) => s.toLowerCase().includes(sk)));
  }
  if (q) {
    list = list.filter(
      (p) =>
        p.title.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        (p.requiredSkills || []).some((s) => s.toLowerCase().includes(q))
    );
  }
  const enriched = list
    .map((p) => ({
      ...p,
      owner: users.get(p.ownerId) || null,
      members: (p.currentMembers || []).map((id) => users.get(id)).filter(Boolean),
      requests: (p.requests || []).map((r) => ({ ...r, user: users.get(r.userId) || null })),
    }))
    .sort((a, b) => Number(b.isFeatured) - Number(a.isFeatured) || new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  res.json({ projects: enriched });
});

app.post('/api/projects', requireAuth, (req, res) => {
  const { title, description, category, type, requiredSkills, rolesNeeded, teammatesRequired, timeline } = req.body || {};
  if (!title?.trim() || !description?.trim()) {
    return res.status(400).json({ error: 'Project title and description are required.' });
  }
  const db = getDb();
  const project = {
    id: makeId('proj'),
    title: title.trim(),
    description: description.trim(),
    category: category?.trim() || 'Web Development',
    type: type?.trim() || 'Hackathon',
    ownerId: req.user.id,
    requiredSkills: Array.isArray(requiredSkills) ? requiredSkills.filter(Boolean) : [],
    rolesNeeded: Array.isArray(rolesNeeded) ? rolesNeeded : [],
    teammatesRequired: Number(teammatesRequired) || 2,
    currentMembers: [req.user.id],
    status: 'open',
    timeline: timeline?.trim() || 'Flexible',
    isFeatured: false,
    requests: [],
    createdAt: new Date().toISOString(),
  };
  db.projects.unshift(project);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({
    project: {
      ...project,
      owner: users.get(project.ownerId),
      members: [users.get(project.ownerId)],
      requests: [],
    },
  });
});

app.patch('/api/projects/:id', requireAuth, (req, res) => {
  const db = getDb();
  const project = db.projects.find((p) => p.id === req.params.id);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  if (project.ownerId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the project owner can update this post.' });
  }
  const allowed = ['title', 'description', 'category', 'type', 'requiredSkills', 'rolesNeeded', 'teammatesRequired', 'timeline', 'status'];
  for (const key of allowed) {
    if (req.body?.[key] !== undefined) project[key] = req.body[key];
  }
  saveDb(db);
  res.json({ project });
});

app.delete('/api/projects/:id', requireAuth, (req, res) => {
  const db = getDb();
  const project = db.projects.find((p) => p.id === req.params.id);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  if (project.ownerId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the project owner can delete this post.' });
  }
  db.projects = db.projects.filter((p) => p.id !== req.params.id);
  saveDb(db);
  res.json({ ok: true });
});

app.post('/api/projects/:id/requests', requireAuth, (req, res) => {
  const db = getDb();
  const project = db.projects.find((p) => p.id === req.params.id);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  if (project.ownerId === req.user.id) {
    return res.status(400).json({ error: 'You are the owner of this project.' });
  }
  if ((project.currentMembers || []).includes(req.user.id)) {
    return res.status(400).json({ error: 'You are already a member of this team.' });
  }
  if ((project.requests || []).some((r) => r.userId === req.user.id && r.status === 'pending')) {
    return res.status(409).json({ error: 'You already have a pending request for this team.' });
  }
  const newReq = {
    id: makeId('preq'),
    userId: req.user.id,
    role: req.body?.role?.trim() || 'Collaborator',
    message: req.body?.message?.trim() || 'Excited to contribute to this project!',
    status: 'pending',
    createdAt: new Date().toISOString(),
  };
  project.requests = [...(project.requests || []), newReq];
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({ request: { ...newReq, user: users.get(req.user.id) } });
});

app.patch('/api/projects/:id/requests/:reqId', requireAuth, (req, res) => {
  const db = getDb();
  const project = db.projects.find((p) => p.id === req.params.id);
  if (!project) return res.status(404).json({ error: 'Project not found.' });
  if (project.ownerId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the project owner can manage join requests.' });
  }
  const joinReq = (project.requests || []).find((r) => r.id === req.params.reqId);
  if (!joinReq) return res.status(404).json({ error: 'Request not found.' });
  const { status } = req.body || {};
  if (!['accepted', 'rejected'].includes(status)) {
    return res.status(400).json({ error: 'Status must be accepted or rejected.' });
  }
  joinReq.status = status;
  if (status === 'accepted' && !project.currentMembers.includes(joinReq.userId)) {
    project.currentMembers.push(joinReq.userId);
  }
  saveDb(db);
  res.json({ project });
});

// ---------- OPPORTUNITY RADAR ----------
app.get('/api/opportunities', (req, res) => {
  const db = getDb();
  const { search = '', category = '', mode = '', featured = '', bookmarkedOnly = '', sort = 'soonest' } = req.query;
  const q = String(search).toLowerCase().trim();
  const userBookmarks = new Set(req.user?.bookmarkedOpportunityIds || []);

  let list = [...db.opportunities];
  if (category && category !== 'All') list = list.filter((o) => o.category === category);
  if (mode && mode !== 'All') {
    list = list.filter((o) => o.mode.toLowerCase().includes(String(mode).toLowerCase()));
  }
  if (featured === 'true') list = list.filter((o) => o.isFeatured);
  if (bookmarkedOnly === 'true') list = list.filter((o) => userBookmarks.has(o.id));
  if (q) {
    list = list.filter(
      (o) =>
        o.title.toLowerCase().includes(q) ||
        o.description.toLowerCase().includes(q) ||
        o.organizer.toLowerCase().includes(q) ||
        o.category.toLowerCase().includes(q) ||
        (o.tags || []).some((t) => t.toLowerCase().includes(q))
    );
  }

  if (sort === 'recent') {
    list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } else {
    list.sort((a, b) => new Date(a.deadline).getTime() - new Date(b.deadline).getTime());
  }

  res.json({
    isDemoData: true,
    opportunities: list.map((o) => ({ ...o, bookmarked: userBookmarks.has(o.id) })),
  });
});

app.post('/api/opportunities', requireAdmin, (req, res) => {
  const { title, description, category, organizer, deadline, eligibility, mode, location, link, isFeatured, tags } = req.body || {};
  if (!title?.trim() || !category?.trim() || !deadline?.trim()) {
    return res.status(400).json({ error: 'Title, category, and deadline are required.' });
  }
  const db = getDb();
  const opp = {
    id: makeId('opp'),
    title: title.trim(),
    description: description?.trim() || '',
    category: category.trim(),
    organizer: organizer?.trim() || 'Campus Organizer (Demo)',
    deadline: deadline.trim(),
    eligibility: eligibility?.trim() || 'Open to all students.',
    mode: mode?.trim() || 'Online',
    location: location?.trim() || 'Remote',
    link: link?.trim() || 'https://example.com',
    isFeatured: Boolean(isFeatured),
    isDemoListing: true,
    tags: Array.isArray(tags) ? tags : [],
    createdAt: new Date().toISOString(),
  };
  db.opportunities.unshift(opp);
  saveDb(db);
  res.status(201).json({ opportunity: opp });
});

app.patch('/api/opportunities/:id', requireAdmin, (req, res) => {
  const db = getDb();
  const opp = db.opportunities.find((o) => o.id === req.params.id);
  if (!opp) return res.status(404).json({ error: 'Opportunity not found.' });
  const allowed = ['title', 'description', 'category', 'organizer', 'deadline', 'eligibility', 'mode', 'location', 'link', 'isFeatured', 'tags'];
  for (const key of allowed) {
    if (req.body?.[key] !== undefined) opp[key] = req.body[key];
  }
  saveDb(db);
  res.json({ opportunity: opp });
});

app.delete('/api/opportunities/:id', requireAdmin, (req, res) => {
  const db = getDb();
  db.opportunities = db.opportunities.filter((o) => o.id !== req.params.id);
  saveDb(db);
  res.json({ ok: true });
});

app.post('/api/opportunities/:id/bookmark', requireAuth, (req, res) => {
  const db = getDb();
  const user = db.users.find((u) => u.id === req.user.id);
  const exists = db.opportunities.some((o) => o.id === req.params.id);
  if (!exists) return res.status(404).json({ error: 'Opportunity not found.' });
  const list = new Set(user.bookmarkedOpportunityIds || []);
  let bookmarked = false;
  if (list.has(req.params.id)) {
    list.delete(req.params.id);
    bookmarked = false;
  } else {
    list.add(req.params.id);
    bookmarked = true;
  }
  user.bookmarkedOpportunityIds = Array.from(list);
  saveDb(db);
  res.json({ bookmarked, bookmarkedOpportunityIds: user.bookmarkedOpportunityIds });
});

// ---------- SENIOR-TO-JUNIOR CONNECT ----------
app.get('/api/mentors', (req, res) => {
  const db = getDb();
  const { search = '', branch = '', area = '' } = req.query;
  const q = String(search).toLowerCase().trim();
  let list = db.users.filter((u) => u.role === 'student' && u.mentorEnabled);
  if (branch && branch !== 'All') list = list.filter((u) => u.branch === branch);
  if (area && area !== 'All') {
    list = list.filter((u) => (u.mentorAreas || []).some((a) => a.toLowerCase().includes(String(area).toLowerCase())));
  }
  if (q) {
    list = list.filter(
      (u) =>
        u.name.toLowerCase().includes(q) ||
        u.branch.toLowerCase().includes(q) ||
        (u.mentorAreas || []).some((a) => a.toLowerCase().includes(q)) ||
        (u.skillsTeach || []).some((s) => s.name.toLowerCase().includes(q))
    );
  }
  res.json({ mentors: list.map(sanitizeUser) });
});

app.get('/api/mentorships', requireAuth, (req, res) => {
  const db = getDb();
  const users = publicUserMap(db);
  const list = db.mentorships
    .filter((m) => m.mentorId === req.user.id || m.menteeId === req.user.id || req.user.role === 'admin')
    .map((m) => ({
      ...m,
      mentor: users.get(m.mentorId) || null,
      mentee: users.get(m.menteeId) || null,
    }))
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  res.json({ mentorships: list });
});

app.post('/api/mentorships', requireAuth, (req, res) => {
  const { mentorId, topic, message, preferredTime } = req.body || {};
  if (!mentorId || !topic?.trim()) {
    return res.status(400).json({ error: 'Mentor and guidance topic are required.' });
  }
  if (mentorId === req.user.id) {
    return res.status(400).json({ error: 'You cannot request mentorship from yourself.' });
  }
  const db = getDb();
  const mentor = db.users.find((u) => u.id === mentorId && u.mentorEnabled);
  if (!mentor) return res.status(404).json({ error: 'Mentor not found.' });
  const item = {
    id: makeId('m'),
    mentorId,
    menteeId: req.user.id,
    topic: topic.trim(),
    message: message?.trim() || '',
    preferredTime: preferredTime?.trim() || mentor.mentorAvailability || 'Flexible',
    status: 'pending',
    scheduledAt: null,
    mentorNotes: '',
    createdAt: new Date().toISOString(),
  };
  db.mentorships.unshift(item);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({
    mentorship: { ...item, mentor: users.get(item.mentorId), mentee: users.get(item.menteeId) },
  });
});

app.patch('/api/mentorships/:id', requireAuth, (req, res) => {
  const db = getDb();
  const item = db.mentorships.find((m) => m.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Mentorship request not found.' });
  if (item.mentorId !== req.user.id && item.menteeId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Not authorized.' });
  }
  const { status, scheduledAt, mentorNotes } = req.body || {};
  if (status) {
    if (!['pending', 'active', 'rejected', 'completed'].includes(status)) {
      return res.status(400).json({ error: 'Invalid status.' });
    }
    if (status === 'completed' && item.status !== 'completed') {
      const mentor = db.users.find((u) => u.id === item.mentorId);
      if (mentor) mentor.mentorSessionsCompleted = (mentor.mentorSessionsCompleted || 0) + 1;
    }
    item.status = status;
  }
  if (scheduledAt !== undefined) item.scheduledAt = scheduledAt;
  if (mentorNotes !== undefined) item.mentorNotes = mentorNotes;
  saveDb(db);
  const users = publicUserMap(db);
  res.json({
    mentorship: { ...item, mentor: users.get(item.mentorId), mentee: users.get(item.menteeId) },
  });
});

// Senior-Junior Q&A
app.get('/api/qa', (req, res) => {
  const db = getDb();
  const users = publicUserMap(db);
  const list = db.qa
    .map((item) => ({
      ...item,
      author: users.get(item.authorId) || null,
      upvoted: req.user ? (item.upvotes || []).includes(req.user.id) : false,
      upvoteCount: (item.upvotes || []).length,
      answers: (item.answers || []).map((a) => ({ ...a, author: users.get(a.authorId) || null })),
    }))
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  res.json({ questions: list });
});

app.post('/api/qa', requireAuth, (req, res) => {
  const { title, body, tag } = req.body || {};
  if (!title?.trim() || !body?.trim()) {
    return res.status(400).json({ error: 'Question title and details are required.' });
  }
  const db = getDb();
  const q = {
    id: makeId('qa'),
    authorId: req.user.id,
    title: title.trim(),
    body: body.trim(),
    tag: tag?.trim() || 'Campus Life',
    upvotes: [req.user.id],
    answers: [],
    createdAt: new Date().toISOString(),
  };
  db.qa.unshift(q);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({
    question: { ...q, author: users.get(q.authorId), upvoteCount: 1, upvoted: true, answers: [] },
  });
});

app.post('/api/qa/:id/answers', requireAuth, (req, res) => {
  const { body } = req.body || {};
  if (!body?.trim()) return res.status(400).json({ error: 'Answer text is required.' });
  const db = getDb();
  const q = db.qa.find((item) => item.id === req.params.id);
  if (!q) return res.status(404).json({ error: 'Question not found.' });
  const ans = {
    id: makeId('ans'),
    authorId: req.user.id,
    body: body.trim(),
    createdAt: new Date().toISOString(),
  };
  q.answers.push(ans);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({ answer: { ...ans, author: users.get(req.user.id) } });
});

app.post('/api/qa/:id/upvote', requireAuth, (req, res) => {
  const db = getDb();
  const q = db.qa.find((item) => item.id === req.params.id);
  if (!q) return res.status(404).json({ error: 'Question not found.' });
  const set = new Set(q.upvotes || []);
  let upvoted = false;
  if (set.has(req.user.id)) {
    set.delete(req.user.id);
  } else {
    set.add(req.user.id);
    upvoted = true;
  }
  q.upvotes = Array.from(set);
  saveDb(db);
  res.json({ upvoted, upvoteCount: q.upvotes.length });
});

// ---------- CAMPUS HELP DESK ----------
app.get('/api/help-requests', (req, res) => {
  const db = getDb();
  const users = publicUserMap(db);
  const { category = '', status = '', urgency = '', search = '' } = req.query;
  const q = String(search).toLowerCase().trim();

  let list = [...db.helpRequests];
  if (category && category !== 'All') list = list.filter((h) => h.category === category);
  if (status && status !== 'All') list = list.filter((h) => h.status === status);
  if (urgency && urgency !== 'All') list = list.filter((h) => h.urgency === urgency);
  if (q) {
    list = list.filter(
      (h) =>
        h.title.toLowerCase().includes(q) ||
        h.description.toLowerCase().includes(q) ||
        h.location.toLowerCase().includes(q) ||
        h.category.toLowerCase().includes(q)
    );
  }
  const enriched = list
    .map((h) => ({
      ...h,
      author: users.get(h.authorId) || null,
      upvoteCount: (h.upvotes || []).length,
      upvoted: req.user ? (h.upvotes || []).includes(req.user.id) : false,
      offers: (h.offers || []).map((o) => ({ ...o, author: users.get(o.authorId) || null })),
    }))
    .sort((a, b) => Number(a.status === 'resolved') - Number(b.status === 'resolved') || new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  res.json({ helpRequests: enriched });
});

app.post('/api/help-requests', requireAuth, (req, res) => {
  const { title, description, category, urgency, location } = req.body || {};
  if (!title?.trim() || !description?.trim()) {
    return res.status(400).json({ error: 'Title and description are required.' });
  }
  const db = getDb();
  const item = {
    id: makeId('hr'),
    authorId: req.user.id,
    title: title.trim(),
    description: description.trim(),
    category: category?.trim() || 'Other',
    urgency: ['Low', 'Normal', 'Urgent'].includes(urgency) ? urgency : 'Normal',
    location: location?.trim() || 'Campus',
    status: 'open',
    upvotes: [req.user.id],
    offers: [],
    createdAt: new Date().toISOString(),
  };
  db.helpRequests.unshift(item);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({
    helpRequest: { ...item, author: users.get(req.user.id), upvoteCount: 1, upvoted: true, offers: [] },
  });
});

app.post('/api/help-requests/:id/offers', requireAuth, (req, res) => {
  const { message } = req.body || {};
  if (!message?.trim()) return res.status(400).json({ error: 'Message is required.' });
  const db = getDb();
  const item = db.helpRequests.find((h) => h.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Help request not found.' });
  const offer = {
    id: makeId('off'),
    authorId: req.user.id,
    message: message.trim(),
    createdAt: new Date().toISOString(),
  };
  item.offers.push(offer);
  saveDb(db);
  const users = publicUserMap(db);
  res.status(201).json({ offer: { ...offer, author: users.get(req.user.id) } });
});

app.patch('/api/help-requests/:id', requireAuth, (req, res) => {
  const db = getDb();
  const item = db.helpRequests.find((h) => h.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Help request not found.' });
  if (item.authorId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Only the request author can update status.' });
  }
  const { status } = req.body || {};
  if (['open', 'resolved'].includes(status)) {
    item.status = status;
  }
  saveDb(db);
  res.json({ helpRequest: item });
});

app.post('/api/help-requests/:id/upvote', requireAuth, (req, res) => {
  const db = getDb();
  const item = db.helpRequests.find((h) => h.id === req.params.id);
  if (!item) return res.status(404).json({ error: 'Help request not found.' });
  const set = new Set(item.upvotes || []);
  let upvoted = false;
  if (set.has(req.user.id)) {
    set.delete(req.user.id);
  } else {
    set.add(req.user.id);
    upvoted = true;
  }
  item.upvotes = Array.from(set);
  saveDb(db);
  res.json({ upvoted, upvoteCount: item.upvotes.length });
});

// Serve built frontend if available (single-server production / demo mode)
const distDir = path.resolve(__dirname, '../../frontend/dist');
if (fs.existsSync(distDir)) {
  app.use(express.static(distDir));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api')) return next();
    res.sendFile(path.join(distDir, 'index.html'));
  });
}

// Error handler
app.use((err, _req, res, _next) => {
  console.error('UniBridge API error:', err);
  res.status(500).json({ error: 'Internal server error.' });
});

app.listen(PORT, () => {
  getDb();
  console.log(`UniBridge API server running on http://localhost:${PORT}`);
});
