// ================================
// CampusVibes Backend - server.js
// ================================
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
require('dotenv').config();

const app = express();

// Middleware
app.use(cors());
app.use(express.json());

// Connect to MongoDB
mongoose.connect(process.env.MONGO_URI)
  .then(() => console.log('✅ MongoDB Connected'))
  .catch(err => console.log('❌ MongoDB Error:', err.message));

// ── MODELS ──────────────────────────────

const UserSchema = new mongoose.Schema({
  name:     { type: String, required: true },
  username: { type: String, required: true, unique: true },
  email:    { type: String, required: true, unique: true },
  password: { type: String, required: true },
  college:  { type: String, required: true },
  avatar:   { type: String, default: '' },
  bio:      { type: String, default: '' },
  followers: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  following: [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
}, { timestamps: true });

const PostSchema = new mongoose.Schema({
  author:   { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content:  { type: String, required: true },
  college:  { type: String },
  likes:    [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
  hashtags: [{ type: String }],
}, { timestamps: true });

PostSchema.pre('save', function(next) {
  const tags = this.content.match(/#(\w+)/g) || [];
  this.hashtags = tags.map(t => t.slice(1).toLowerCase());
  next();
});

const EventSchema = new mongoose.Schema({
  title:       { type: String, required: true },
  description: { type: String, required: true },
  organizer:   { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  college:     { type: String },
  category:    { type: String, enum: ['cultural','tech','sports','festival','academic','other'], default: 'other' },
  date:        { type: Date, required: true },
  time:        { type: String, required: true },
  venue:       { type: String, required: true },
  isFree:      { type: Boolean, default: true },
  attendees:   [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
}, { timestamps: true });

const HangoutSchema = new mongoose.Schema({
  creator:     { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  title:       { type: String, required: true },
  description: { type: String },
  college:     { type: String },
  vibe:        { type: String, enum: ['chill','study','party','food','sports','other'], default: 'chill' },
  date:        { type: Date, required: true },
  time:        { type: String, required: true },
  location:    { type: String, required: true },
  maxSpots:    { type: Number, default: 10 },
  attendees:   [{ type: mongoose.Schema.Types.ObjectId, ref: 'User' }],
}, { timestamps: true });

const CommentSchema = new mongoose.Schema({
  post:    { type: mongoose.Schema.Types.ObjectId, ref: 'Post', required: true },
  author:  { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  content: { type: String, required: true },
}, { timestamps: true });

const User    = mongoose.model('User',    UserSchema);
const Post    = mongoose.model('Post',    PostSchema);
const Event   = mongoose.model('Event',   EventSchema);
const Hangout = mongoose.model('Hangout', HangoutSchema);
const Comment = mongoose.model('Comment', CommentSchema);

// ── JWT HELPER ───────────────────────────
const jwt  = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const makeToken = (id) => jwt.sign({ id }, process.env.JWT_SECRET, { expiresIn: '7d' });

const protect = async (req, res, next) => {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer '))
    return res.status(401).json({ success: false, message: 'Not logged in' });
  try {
    const decoded = jwt.verify(auth.split(' ')[1], process.env.JWT_SECRET);
    req.user = await User.findById(decoded.id).select('-password');
    next();
  } catch {
    res.status(401).json({ success: false, message: 'Invalid token' });
  }
};

// ── HEALTH CHECK ─────────────────────────
app.get('/api/health', (req, res) => {
  res.json({ success: true, message: 'CampusVibes API is running 🚀', version: '1.0.0' });
});

// ══════════════════════════════════════════
// AUTH ROUTES
// ══════════════════════════════════════════

// Register
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, username, email, password, college } = req.body;
    if (!name || !username || !email || !password || !college)
      return res.status(400).json({ success: false, message: 'All fields are required' });

    const exists = await User.findOne({ $or: [{ email }, { username }] });
    if (exists)
      return res.status(400).json({ success: false, message: 'Email or username already taken' });

    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({ name, username, email, password: hashed, college });
    const token = makeToken(user._id);

    res.status(201).json({ success: true, token, user: { id: user._id, name, username, email, college } });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Login
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email }).select('+password');
    if (!user || !(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ success: false, message: 'Wrong email or password' });

    const token = makeToken(user._id);
    res.json({ success: true, token, user: { id: user._id, name: user.name, username: user.username, email: user.email, college: user.college, avatar: user.avatar } });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Get my profile
app.get('/api/auth/me', protect, async (req, res) => {
  res.json({ success: true, user: req.user });
});

// ══════════════════════════════════════════
// POST ROUTES
// ══════════════════════════════════════════

// Get all posts (feed)
app.get('/api/posts', protect, async (req, res) => {
  try {
    const { tab = 'all', page = 1 } = req.query;
    const limit = 10;
    const skip  = (page - 1) * limit;
    let query = {};
    if (tab === 'campus')  query.college = req.user.college;
    if (tab === 'friends') query.author  = { $in: [...req.user.following, req.user._id] };

    const posts = await Post.find(query)
      .populate('author', 'name username avatar college')
      .sort({ createdAt: -1 })
      .skip(skip).limit(limit);

    const total = await Post.countDocuments(query);
    res.json({ success: true, posts, total });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Create post
app.post('/api/posts', protect, async (req, res) => {
  try {
    const { content } = req.body;
    if (!content) return res.status(400).json({ success: false, message: 'Content is required' });
    const post = await Post.create({ author: req.user._id, content, college: req.user.college });
    await post.populate('author', 'name username avatar college');
    res.status(201).json({ success: true, post });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Like / Unlike post
app.post('/api/posts/:id/like', protect, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ success: false, message: 'Post not found' });
    const liked = post.likes.includes(req.user._id);
    if (liked) post.likes.pull(req.user._id);
    else post.likes.push(req.user._id);
    await post.save();
    res.json({ success: true, liked: !liked, likeCount: post.likes.length });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Delete post
app.delete('/api/posts/:id', protect, async (req, res) => {
  try {
    const post = await Post.findById(req.params.id);
    if (!post) return res.status(404).json({ success: false, message: 'Post not found' });
    if (post.author.toString() !== req.user._id.toString())
      return res.status(403).json({ success: false, message: 'Not your post' });
    await post.deleteOne();
    res.json({ success: true, message: 'Post deleted' });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ══════════════════════════════════════════
// COMMENT ROUTES
// ══════════════════════════════════════════

// Get comments for a post
app.get('/api/posts/:id/comments', async (req, res) => {
  try {
    const comments = await Comment.find({ post: req.params.id })
      .populate('author', 'name username avatar')
      .sort({ createdAt: -1 });
    res.json({ success: true, comments });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Add comment
app.post('/api/posts/:id/comments', protect, async (req, res) => {
  try {
    const comment = await Comment.create({ post: req.params.id, author: req.user._id, content: req.body.content });
    await comment.populate('author', 'name username avatar');
    res.status(201).json({ success: true, comment });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ══════════════════════════════════════════
// EVENT ROUTES
// ══════════════════════════════════════════

// Get all events
app.get('/api/events', async (req, res) => {
  try {
    const { category, college } = req.query;
    let query = { date: { $gte: new Date() } };
    if (category) query.category = category;
    if (college)  query.college  = college;
    const events = await Event.find(query)
      .populate('organizer', 'name username avatar')
      .sort({ date: 1 });
    res.json({ success: true, events });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Create event
app.post('/api/events', protect, async (req, res) => {
  try {
    const { title, description, category, date, time, venue, isFree } = req.body;
    const event = await Event.create({
      title, description, category, date, time, venue, isFree,
      organizer: req.user._id, college: req.user.college,
      attendees: [req.user._id]
    });
    await event.populate('organizer', 'name username avatar');
    res.status(201).json({ success: true, event });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Attend / Unattend event
app.post('/api/events/:id/attend', protect, async (req, res) => {
  try {
    const event = await Event.findById(req.params.id);
    if (!event) return res.status(404).json({ success: false, message: 'Event not found' });
    const attending = event.attendees.includes(req.user._id);
    if (attending) event.attendees.pull(req.user._id);
    else event.attendees.push(req.user._id);
    await event.save();
    res.json({ success: true, attending: !attending, count: event.attendees.length });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ══════════════════════════════════════════
// HANGOUT ROUTES
// ══════════════════════════════════════════

// Get all hangouts
app.get('/api/hangouts', async (req, res) => {
  try {
    const { vibe } = req.query;
    let query = { date: { $gte: new Date() } };
    if (vibe) query.vibe = vibe;
    const hangouts = await Hangout.find(query)
      .populate('creator', 'name username avatar')
      .populate('attendees', 'name username avatar')
      .sort({ date: 1 });
    res.json({ success: true, hangouts });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Create hangout
app.post('/api/hangouts', protect, async (req, res) => {
  try {
    const { title, description, vibe, date, time, location, maxSpots } = req.body;
    const hangout = await Hangout.create({
      title, description, vibe, date, time, location, maxSpots,
      creator: req.user._id, college: req.user.college,
      attendees: [req.user._id]
    });
    await hangout.populate('creator', 'name username avatar');
    res.status(201).json({ success: true, hangout });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Join / Leave hangout
app.post('/api/hangouts/:id/join', protect, async (req, res) => {
  try {
    const hangout = await Hangout.findById(req.params.id);
    if (!hangout) return res.status(404).json({ success: false, message: 'Hangout not found' });
    const joined = hangout.attendees.includes(req.user._id);
    if (joined) {
      hangout.attendees.pull(req.user._id);
    } else {
      if (hangout.attendees.length >= hangout.maxSpots)
        return res.status(400).json({ success: false, message: 'Hangout is full!' });
      hangout.attendees.push(req.user._id);
    }
    await hangout.save();
    res.json({ success: true, joined: !joined, spotsLeft: hangout.maxSpots - hangout.attendees.length });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ══════════════════════════════════════════
// USER ROUTES
// ══════════════════════════════════════════

// Get user profile
app.get('/api/users/:username', async (req, res) => {
  try {
    const user = await User.findOne({ username: req.params.username }).select('-password');
    if (!user) return res.status(404).json({ success: false, message: 'User not found' });
    res.json({ success: true, user });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Follow / Unfollow user
app.post('/api/users/:id/follow', protect, async (req, res) => {
  try {
    if (req.params.id === req.user._id.toString())
      return res.status(400).json({ success: false, message: 'Cannot follow yourself' });
    const target = await User.findById(req.params.id);
    if (!target) return res.status(404).json({ success: false, message: 'User not found' });
    const following = target.followers.includes(req.user._id);
    if (following) {
      target.followers.pull(req.user._id);
      await User.findByIdAndUpdate(req.user._id, { $pull: { following: req.params.id } });
    } else {
      target.followers.push(req.user._id);
      await User.findByIdAndUpdate(req.user._id, { $addToSet: { following: req.params.id } });
    }
    await target.save();
    res.json({ success: true, following: !following });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Search
app.get('/api/search', async (req, res) => {
  try {
    const { q } = req.query;
    if (!q) return res.status(400).json({ success: false, message: 'Query required' });
    const regex = new RegExp(q, 'i');
    const [users, posts, events] = await Promise.all([
      User.find({ $or: [{ name: regex }, { username: regex }, { college: regex }] }).select('-password').limit(5),
      Post.find({ content: regex }).populate('author', 'name username avatar').limit(5),
      Event.find({ $or: [{ title: regex }, { venue: regex }] }).limit(5),
    ]);
    res.json({ success: true, users, posts, events });
  } catch (err) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// ── START SERVER ─────────────────────────
const PORT = process.env.PORT || 3001;
app.listen(PORT, () => {
  console.log(`\n🚀 CampusVibes running on port ${PORT}`);
  console.log(`🌐 Health: http://localhost:${PORT}/api/health\n`);
});
