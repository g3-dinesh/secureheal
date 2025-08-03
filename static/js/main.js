document.addEventListener("DOMContentLoaded", () => {
    // Mobile menu toggle
    const menuToggle = document.querySelector(".menu-toggle")
    const navLinks = document.querySelector(".nav-links")
  
    if (menuToggle) {
      menuToggle.addEventListener("click", function () {
        navLinks.classList.toggle("active")
        this.classList.toggle("active")
      })
    }
  
    // Close flash messages
    const closeButtons = document.querySelectorAll(".close-flash")
  
    closeButtons.forEach((button) => {
      button.addEventListener("click", function () {
        this.parentElement.style.opacity = "0"
        setTimeout(() => {
          this.parentElement.style.display = "none"
        }, 300)
      })
    })
  
    // Smooth scroll for anchor links
    const anchorLinks = document.querySelectorAll('a[href^="#"]')
  
    anchorLinks.forEach((link) => {
      link.addEventListener("click", function (e) {
        // Skip if it's a dropdown toggle or has no hash
        if (this.classList.contains("dropdown-toggle") || this.getAttribute("href") === "#") {
          return
        }
  
        e.preventDefault()
  
        const targetId = this.getAttribute("href")
        const targetElement = document.querySelector(targetId)
  
        if (targetElement) {
          window.scrollTo({
            top: targetElement.offsetTop - 80,
            behavior: "smooth",
          })
  
          // Update URL hash without scrolling
          history.pushState(null, null, targetId)
        }
      })
    })
  })
  