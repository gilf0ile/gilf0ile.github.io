---
layout: default
title: Home
permalink: /
---

<section id="about">
  <p>{{ site.description }}</p>
</section>

<section id="writing">
  <span class="h1"><a href="{{ '/blog/' | relative_url }}">Articles</a></span>
  {% include post-list.html posts=site.posts %}
</section>
