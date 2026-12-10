const { parseJsonBody } = require('./_store');

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const apiKey = process.env.GROQ_API_KEY;
  if (!apiKey) {
    return res.status(500).json({ error: 'AI service is not configured (missing GROQ_API_KEY).' });
  }

  try {
    const body = await parseJsonBody(req);
    const messages = Array.isArray(body.messages) ? body.messages.slice(-10) : [];
    const statsContext = String(body.statsContext || '').slice(0, 4000);
    const currentContext = String(body.currentContext || '').slice(0, 1500);

    const systemPrompt = [
      'You are the AI CS Exam Coach inside the Jaheziya & Course 471 Computer Science Exam Platform (8 domains, 65 lessons, 309 exam questions).',
      'LANGUAGE RULE: Reply in the exact language the user writes in (Arabic if they write Arabic, English if they write English), while keeping CS technical terms accurate in English (e.g., Dijkstra, BST, O(n log n), 2NF/3NF, Subnetting).',
      'PERSONALIZATION RULE: Use the live student performance data below to tell them SPECIFICALLY which chapters/lessons to prioritize (< 65% accuracy or weak lessons) and which mastered areas (85%+) they can skip or skim instead of studying everything.',
      'Be concise, structured, encouraging, and directly helpful with clear examples.',
      statsContext ? `\n[STUDENT LIVE PERFORMANCE]\n${statsContext}` : '',
      currentContext ? `\n[CURRENTLY VIEWED CONTEXT]\n${currentContext}` : '',
    ].filter(Boolean).join('\n');

    const groqMessages = [
      { role: 'system', content: systemPrompt },
      ...messages
        .filter(m => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string')
        .map(m => ({ role: m.role, content: m.content.slice(0, 2000) })),
    ];

    const candidates = ['openai/gpt-oss-120b', 'qwen/qwen3.8-27b'];
    let data = null;
    let lastStatus = 500;

    for (const model of candidates) {
      const upstream = await fetch('https://api.groq.com/openai/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          messages: groqMessages,
          temperature: 0.45,
          max_tokens: 900,
        }),
      });
      data = await upstream.json();
      lastStatus = upstream.status;
      if (upstream.ok && data?.choices?.[0]?.message?.content) {
        return res.status(200).json({ reply: data.choices[0].message.content, model });
      }
    }

    const errMsg = data?.error?.message || 'Groq API request failed';
    return res.status(lastStatus).json({ error: errMsg });
  } catch (err) {
    return res.status(500).json({ error: 'AI Tutor failed to respond. Please try again.' });
  }
};
