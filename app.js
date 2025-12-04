const express = require('express')
const path = require('path')
const { open } = require('sqlite')
const sqlite3 = require('sqlite3')

const dbPath = path.join(__dirname, 'twitterClone.db')

const app = express()
app.use(express.json())

const jwt = require('jsonwebtoken')
const bcrypt = require('bcrypt')

let db = null

const initializeServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    })

    app.listen(3000, () => {
      console.log('server listens at 3000')
    })
  } catch (error) {
    console.log('Error')
  }
}

initializeServer()

// API 1 - Register
app.post('/register/', async (request, response) => {
  const { username, password, name, gender } = request.body
  const sqlQuery = 'SELECT * FROM user WHERE username = ?'
  const dbReponse = await db.get(sqlQuery, [username])

  if (dbReponse !== undefined) {
    response.status(400).send('User already exists')
  } else {
    if (password.length < 6) {
      response.status(400).send('Password is too short')
    } else {
      const encryptedPassword = await bcrypt.hash(password, 10)
      const addUserQuery =
        'INSERT INTO user (username,password,name,gender) VALUES (?,?,?,?) ;'
      await db.run(addUserQuery, [
        username,
        encryptedPassword,
        name,
        gender,
      ])
      response.status(200).send('User created successfully')
    }
  }
})

// API 2 - Login
app.post('/login/', async (request, response) => {
  const { username, password } = request.body
  const sqlQuery = 'SELECT * FROM user WHERE username=? ;'
  const dbResponse = await db.get(sqlQuery, [username])

  if (dbResponse === undefined) {
    response.status(400).send('Invalid user')
  } else {
    const hashFlag = await bcrypt.compare(password, dbResponse.password)
    if (hashFlag === true) {
      const payload = { userId: dbResponse.user_id }
      const jwtToken = jwt.sign(payload, 'TWITTER')
      response.send({ jwtToken })
    } else {
      response.status(400).send('Invalid password')
    }
  }
})

// JWT Authentication middleware
const authentication = (request, response, next) => {
  const authHeader = request.headers.authorization

  if (authHeader === undefined) {
    return response.status(401).send('Invalid JWT Token')
  }

  const jwtToken = authHeader.split(' ')[1]

  jwt.verify(jwtToken, 'TWITTER', (error, payload) => {
    if (error) {
      response.status(401).send('Invalid JWT Token')
    } else {
      request.userId = payload.userId
      next()
    }
  })
}

// API 3 - Feed
app.get('/user/tweets/feed/', authentication, async (request, response) => {
  const userId = request.userId

  const sqlQuery = `
    SELECT user.username, tweet.tweet, tweet.date_time AS dateTime
    FROM follower 
    INNER JOIN tweet ON follower.following_user_id = tweet.user_id 
    INNER JOIN user ON tweet.user_id = user.user_id 
    WHERE follower.follower_user_id = ?
    ORDER BY tweet.date_time DESC
    LIMIT 4;
  `
  const dbResponse = await db.all(sqlQuery, [userId])
  response.send(dbResponse)
})

// API 4 - Following
app.get('/user/following/', authentication, async (request, response) => {
  const userId = request.userId

  const sqlQuery = `
    SELECT name 
    FROM user 
    INNER JOIN follower ON user.user_id = follower.following_user_id 
    WHERE follower.follower_user_id = ?;
  `
  const dbResponse = await db.all(sqlQuery, [userId])
  response.send(dbResponse)
})

// API 5 - Followers
app.get('/user/followers/', authentication, async (request, response) => {
  const userId = request.userId

  const sqlQuery = `
    SELECT name 
    FROM user 
    INNER JOIN follower ON user.user_id = follower.follower_user_id 
    WHERE follower.following_user_id = ?;
  `
  const dbResponse = await db.all(sqlQuery, [userId])
  response.send(dbResponse)
})

/* ==========================
   API 6 - Tweet Details
========================== */
app.get('/tweets/:tweetId/', authentication, async (request, response) => {
  const { tweetId } = request.params
  const userId = request.userId

  // Check access
  const accessQuery = `
    SELECT * FROM tweet 
    INNER JOIN follower 
    ON tweet.user_id = follower.following_user_id
    WHERE tweet.tweet_id = ? AND follower.follower_user_id = ?;
  `
  const canAccess = await db.get(accessQuery, [tweetId, userId])

  if (canAccess === undefined) {
    return response.status(401).send('Invalid Request')
  }

  const tweetQuery = `
    SELECT 
      tweet.tweet,
      tweet.date_time AS dateTime,
      (SELECT COUNT(*) FROM like WHERE tweet_id = ?) AS likes,
      (SELECT COUNT(*) FROM reply WHERE tweet_id = ?) AS replies
    FROM tweet
    WHERE tweet_id = ?;
  `
  const result = await db.get(tweetQuery, [tweetId, tweetId, tweetId])
  response.send(result)
})

/* ==========================
   API 7 - Likes List
========================== */
app.get('/tweets/:tweetId/likes/', authentication, async (request, response) => {
  const { tweetId } = request.params
  const userId = request.userId

  const accessQuery = `
    SELECT * FROM tweet 
    INNER JOIN follower ON tweet.user_id = follower.following_user_id
    WHERE tweet_id = ? AND follower.follower_user_id = ?;
  `
  const canAccess = await db.get(accessQuery, [tweetId, userId])

  if (canAccess === undefined) {
    return response.status(401).send('Invalid Request')
  }

  const likesQuery = `
    SELECT username 
    FROM user 
    INNER JOIN like ON user.user_id = like.user_id 
    WHERE like.tweet_id = ?;
  `
  const list = await db.all(likesQuery, [tweetId])

  response.send({ likes: list.map(each => each.username) })
})

/* ==========================
   API 8 - Replies List
========================== */
app.get('/tweets/:tweetId/replies/', authentication, async (request, response) => {
  const { tweetId } = request.params
  const userId = request.userId

  const accessQuery = `
    SELECT * FROM tweet 
    INNER JOIN follower ON tweet.user_id = follower.following_user_id
    WHERE tweet_id = ? AND follower.follower_user_id = ?;
  `
  const canAccess = await db.get(accessQuery, [tweetId, userId])

  if (canAccess === undefined) {
    return response.status(401).send('Invalid Request')
  }

  const replyQuery = `
    SELECT user.name, reply.reply
    FROM reply 
    INNER JOIN user ON reply.user_id = user.user_id
    WHERE reply.tweet_id = ?;
  `
  const list = await db.all(replyQuery, [tweetId])

  response.send({ replies: list })
})

/* ==========================
   API 9 - User All Tweets
========================== */
app.get('/user/tweets/', authentication, async (request, response) => {
  const userId = request.userId

  const sqlQuery = `
    SELECT 
      tweet.tweet,
      tweet.date_time AS dateTime,
      (SELECT COUNT(*) FROM like WHERE like.tweet_id = tweet.tweet_id) AS likes,
      (SELECT COUNT(*) FROM reply WHERE reply.tweet_id = tweet.tweet_id) AS replies
    FROM tweet 
    WHERE tweet.user_id = ?;
  `
  const list = await db.all(sqlQuery, [userId])
  response.send(list)
})

/* ==========================
   API 10 - Create Tweet
========================== */
app.post('/user/tweets/', authentication, async (request, response) => {
  const { tweet } = request.body
  const userId = request.userId

  const createQuery = `
    INSERT INTO tweet (tweet, user_id, date_time)
    VALUES (?, ?, datetime('now'));
  `
  await db.run(createQuery, [tweet, userId])
  response.send('Created a Tweet')
})

/* ==========================
   API 11 - Delete Tweet
========================== */
app.delete('/tweets/:tweetId/', authentication, async (request, response) => {
  const { tweetId } = request.params
  const userId = request.userId

  const checkQuery = `
    SELECT * FROM tweet 
    WHERE tweet_id = ? AND user_id = ?;
  `
  const tweet = await db.get(checkQuery, [tweetId, userId])

  if (tweet === undefined) {
    return response.status(401).send('Invalid Request')
  }

  const deleteQuery = `
    DELETE FROM tweet WHERE tweet_id = ?;
  `
  await db.run(deleteQuery, [tweetId])
  response.send('Tweet Removed')
})

module.exports = app
